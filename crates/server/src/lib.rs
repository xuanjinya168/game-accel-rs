//! Core QUIC/UDP & HTTP/3 Hysteria2 server library and Web Admin Panel boundary.
//!
//! Structured per *Zero To Production in Rust* (Palmieri) and *Clean Architecture* (Martin):
//! `lib.rs` exposes cohesive server orchestration and domain services for black-box testing,
//! while `main.rs` remains a thin CLI configuration adapter.

pub(crate) mod anytls;
pub mod audit_log;
pub mod auth_guard;
pub mod crypto;
pub(crate) mod dns;
mod hy2;
pub(crate) mod masquerade;
pub(crate) mod nat;
pub mod panel;
pub(crate) mod quic;
pub mod store;

use crate::anytls::AnyTlsServerOptions;
use crate::nat::FullConeNat;
use crate::quic::{
    bind_tuned_udp_socket, build_server_config_from_cert, build_tcp_tls_config,
    load_or_generate_cert_key,
};
use crate::store::{AppState, InitParams, LiveCounters};
use anyhow::{Context, Result};
use protocol::auth::{AUTH_ERR, AUTH_MAGIC, AUTH_OK, read_auth_request_after_magic};
use protocol::domain::{AccessLogRecord, AccessOutcome};
use protocol::frame::{ATYP_DOMAIN, TargetAddr};
use protocol::pacer::UdpDupPacer;
use protocol::sniff::{extract_root_domain, sniff_first_packet};
use quinn::Endpoint;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tracing::{error, info, warn};

const INTERNAL_PANEL_HOST: &str = "panel.gacl.local";
const INTERNAL_PANEL_TUN_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1));
pub(crate) const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Idle timeout enforced on the remaining direction of a spliced TCP stream after
/// the opposite direction reaches EOF (prevents half-closed zombie FD exhaustion).
const HALF_CLOSE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Validated runtime options passed from the CLI binary into the server engine.
#[derive(Debug, Clone)]
pub struct ServerOptions {
    pub listen: SocketAddr,
    pub tcp_listen: Option<SocketAddr>,
    pub tcp_fallback: Option<SocketAddr>,
    pub panel_listen: String,
    pub data_file: PathBuf,
    /// Seed token for the default link, used only when `data_file` does not exist yet
    /// (`None` = generate a random one).
    pub token: Option<String>,
    /// Initial admin password, used only when `data_file` does not exist yet.
    pub panel_pass: Option<String>,
    pub public_host: String,
    pub sni: String,
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    pub dev_domain: String,
    pub masquerade_dir: Option<PathBuf>,
    pub brutal_mbps: u32,
}

/// Maps authenticated tunnel-only panel aliases (`panel.gacl.local`, `198.18.0.1`,
/// or `public_host:panel_port` / `sni:panel_port`) to the loopback Web Admin Panel
/// so port 9090 never needs to be exposed on the public internet.
#[derive(Clone)]
pub(crate) struct PanelRoute {
    pub(crate) local_addr: SocketAddr,
    pub(crate) state: Arc<AppState>,
}

impl PanelRoute {
    pub(crate) fn resolve_target(&self, target: &TargetAddr) -> Option<SocketAddr> {
        let panel_port = self.local_addr.port();
        match target {
            TargetAddr::Domain(host, port) => {
                if host.eq_ignore_ascii_case(INTERNAL_PANEL_HOST)
                    && (*port == 80 || *port == panel_port)
                {
                    return Some(self.local_addr);
                }
                if *port == panel_port {
                    let (sni, public_host) = self.state.panel_aliases();
                    if host.eq_ignore_ascii_case(&sni) || host.eq_ignore_ascii_case(&public_host) {
                        return Some(self.local_addr);
                    }
                }
                None
            }
            TargetAddr::Ip(addr) => {
                if addr.ip() == INTERNAL_PANEL_TUN_IP
                    && (addr.port() == 80 || addr.port() == panel_port)
                {
                    return Some(self.local_addr);
                }
                if addr.port() == panel_port
                    && self.state.panel_aliases().1 == addr.ip().to_string()
                {
                    return Some(self.local_addr);
                }
                None
            }
        }
    }
}

/// Connection-scoped authenticated identity & accounting context shared across all
/// TCP streams and UDP NAT sessions of a single client connection.
pub(crate) struct StreamContext {
    pub(crate) counters: Arc<LiveCounters>,
    pub(crate) state: Arc<AppState>,
    pub(crate) link_id: String,
    pub(crate) link_name: String,
    pub(crate) client_ip: String,
    pub(crate) panel_route: Option<Arc<PanelRoute>>,
}

/// Per-stream target metadata used by the shared zero-stall TCP splice & audit helper.
pub(crate) struct TcpAuditMeta {
    pub(crate) host_name: String,
    pub(crate) port: u16,
    pub(crate) was_ip: bool,
    pub(crate) is_internal_panel: bool,
    pub(crate) started: Instant,
}

/// Shared zero-stall bidirectional TCP splice and first-packet protocol/SNI sniffer
/// used by `GACL`, `Hysteria2`, and `AnyTLS` streams.
pub(crate) async fn splice_and_audit_tcp<W, R>(
    mut proxy_send: W,
    mut proxy_recv: R,
    tcp: tokio::net::TcpStream,
    meta: TcpAuditMeta,
    ctx: &StreamContext,
) -> Result<()>
where
    W: AsyncWrite + Unpin + Send + 'static,
    R: AsyncRead + Unpin + Send + 'static,
{
    let (mut tcp_read, mut tcp_write) = tcp.into_split();
    let (c2s_eof_tx, mut c2s_eof_rx) = tokio::sync::watch::channel(false);
    let (s2c_eof_tx, mut s2c_eof_rx) = tokio::sync::watch::channel(false);

    // Start reverse pipe (server -> client) IMMEDIATELY so server-first protocols
    // (SSH, MySQL, game banners) suffer ZERO sniff delay, counting bytes per chunk in real time.
    let c_rx = ctx.counters.clone();
    let s2c = tokio::spawn(async move {
        let n_total = protocol::io::copy_with_counter_half_close(
            &mut tcp_read,
            &mut proxy_send,
            &c_rx.rx_bytes,
            &mut c2s_eof_rx,
            HALF_CLOSE_IDLE_TIMEOUT,
        )
        .await;
        let _ = proxy_send.shutdown().await;
        let _ = s2c_eof_tx.send(true);
        n_total
    });

    // Forward pipe (client -> server): opportunistically sniff the very first client chunk
    // without blocking `s2c` or adding any timeout latency, then stream-count in real time.
    let c_tx = ctx.counters.clone();
    let initial_host = meta.host_name;
    let port = meta.port;
    let was_ip = meta.was_ip;
    let c2s = tokio::spawn(async move {
        let mut proto = if port == 443 {
            "HTTPS"
        } else if port == 80 {
            "HTTP"
        } else {
            "TCP"
        };
        let mut final_host = initial_host;
        let mut n_total = 0u64;

        let mut first_buf = vec![0u8; 4096];
        if let Ok(first_n) = protocol::io::read_with_half_close_idle(
            &mut proxy_recv,
            &mut first_buf,
            &mut s2c_eof_rx,
            HALF_CLOSE_IDLE_TIMEOUT,
        )
        .await
            && first_n > 0
        {
            if let Some((sniffed_proto, sniffed_host)) = sniff_first_packet(&first_buf[..first_n]) {
                proto = sniffed_proto;
                if was_ip || final_host.is_empty() {
                    final_host = sniffed_host;
                }
            }
            if tcp_write.write_all(&first_buf[..first_n]).await.is_ok() {
                c_tx.tx_bytes.fetch_add(first_n as u64, Ordering::Relaxed);
                n_total += first_n as u64;
                n_total += protocol::io::copy_with_counter_half_close(
                    &mut proxy_recv,
                    &mut tcp_write,
                    &c_tx.tx_bytes,
                    &mut s2c_eof_rx,
                    HALF_CLOSE_IDLE_TIMEOUT,
                )
                .await;
            }
        }
        let _ = tcp_write.shutdown().await;
        let _ = c2s_eof_tx.send(true);
        (n_total, proto, final_host)
    });

    let (tx_res, rx_res) = tokio::join!(c2s, s2c);
    let (tx_bytes, proto, final_host) = tx_res.unwrap_or((0, "TCP", String::new()));
    let rx_bytes = rx_res.unwrap_or(0);

    if !meta.is_internal_panel {
        ctx.state.record_access(AccessLogRecord {
            link_id: ctx.link_id.clone(),
            link_name: ctx.link_name.clone(),
            client_ip: ctx.client_ip.clone(),
            proto: proto.to_string(),
            root_domain: extract_root_domain(&final_host),
            target: format!("{final_host}:{port}"),
            tx_bytes,
            rx_bytes,
            duration_ms: meta.started.elapsed().as_millis() as u64,
            outcome: AccessOutcome::Ok,
        });
    }
    Ok(())
}

/// Bootstraps persistent state, background quota/persistence workers, optional Web Admin Panel,
/// optional AnyTLS TCP listener, and the main dual-protocol (`GACL` + `Hysteria2`) QUIC accept loop.
pub async fn run_server(opts: ServerOptions) -> Result<()> {
    let has_real_cert = opts.cert.is_some() && opts.key.is_some();
    let effective_sni = if opts.sni != "localhost" {
        opts.sni.clone()
    } else {
        opts.dev_domain.clone()
    };

    let (state, generated_pass) = AppState::load_or_init(InitParams {
        data_path: opts.data_file.clone(),
        seed_token: opts
            .token
            .clone()
            .filter(|t| !t.trim().is_empty())
            .unwrap_or_else(|| crate::crypto::generate_random_str(24)),
        public_host: opts.public_host.clone(),
        udp_port: opts.listen.port(),
        tcp_port: opts.tcp_listen.map(|a| a.port()),
        sni: effective_sni,
        insecure: !has_real_cert,
        initial_panel_pass: opts.panel_pass.clone(),
    })?;

    info!("state store loaded from {:?}", state.data_path());
    if let Some(pass) = generated_pass {
        info!("============================================================");
        info!("  Web Admin Panel initialized!");
        info!("  Username: admin");
        info!("  Password: {}", pass);
        info!("============================================================");
    }

    // Periodic 15s traffic counter persistence + online quota/expiry enforcement
    let flush_state = state.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(15));
        loop {
            tick.tick().await;
            flush_state.enforce_limits_and_kick();
            if let Err(e) = flush_state.sync_and_save() {
                warn!("failed to flush traffic counters: {:#}", e);
            }
        }
    });

    // Optional built-in Web Admin Panel (default 127.0.0.1:9090, reachable inside authenticated tunnel)
    let panel_route = if !opts.panel_listen.eq_ignore_ascii_case("none") {
        let panel_addr: SocketAddr = opts
            .panel_listen
            .parse()
            .with_context(|| format!("invalid --panel-listen address: {}", opts.panel_listen))?;
        let panel_state = state.clone();
        tokio::spawn(async move {
            if let Err(e) = panel::run_panel_server(panel_addr, panel_state).await {
                error!("web panel server error: {:#}", e);
            }
        });
        info!(
            "tunnel-only panel aliases enabled: http://{INTERNAL_PANEL_HOST} and http://{INTERNAL_PANEL_TUN_IP} -> {panel_addr}"
        );
        Some(Arc::new(PanelRoute {
            local_addr: panel_addr,
            state: state.clone(),
        }))
    } else {
        None
    };

    let (certs, key) =
        load_or_generate_cert_key(opts.cert.as_deref(), opts.key.as_deref(), &opts.dev_domain)?;
    let masquerade_dir = opts.masquerade_dir.map(Arc::new);

    // Optional AnyTLS TCP listener sharing the exact same cert, tokens, counters, and panel route
    if let Some(tcp_listen) = opts.tcp_listen {
        let tcp_tls_config = build_tcp_tls_config(certs.clone(), key.clone_key())?;
        let anytls_opts = AnyTlsServerOptions {
            listen: tcp_listen,
            tls_config: tcp_tls_config,
            state: state.clone(),
            panel_route: panel_route.clone(),
            fallback_addr: opts.tcp_fallback,
            masquerade_dir: masquerade_dir.clone(),
        };
        tokio::spawn(async move {
            if let Err(e) = anytls::run_anytls_server(anytls_opts).await {
                error!("AnyTLS TCP server error: {:#}", e);
            }
        });
    }

    let server_config = build_server_config_from_cert(certs, key, opts.brutal_mbps)?;
    let udp_sock = bind_tuned_udp_socket(opts.listen)?;
    let endpoint = Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        udp_sock,
        Arc::new(quinn::TokioRuntime),
    )?;
    if let Some(dir) = &masquerade_dir {
        info!("HTTP/3 static masquerade enabled from {:?}", dir);
    }
    info!("QUIC server listening on udp://{}", opts.listen);

    while let Some(incoming) = endpoint.accept().await {
        let state = state.clone();
        let panel_route = panel_route.clone();
        let masquerade_dir = masquerade_dir.clone();
        tokio::spawn(async move {
            match incoming.await {
                Ok(conn) => {
                    let remote = conn.remote_address();
                    info!("new QUIC connection from {}", remote);
                    if let Err(e) =
                        handle_connection(conn, state, panel_route, masquerade_dir).await
                    {
                        warn!("connection {} closed: {:#}", remote, e);
                    }
                }
                Err(e) => warn!("incoming handshake failed: {}", e),
            }
        });
    }

    Ok(())
}

pub(crate) async fn handle_connection(
    conn: quinn::Connection,
    state: Arc<AppState>,
    panel_route: Option<Arc<PanelRoute>>,
    masquerade_dir: Option<Arc<PathBuf>>,
) -> Result<()> {
    let (mut auth_send, mut auth_recv) = conn.accept_bi().await.context("accept auth stream")?;
    let mut first_four = [0u8; 4];
    auth_recv
        .read_exact(&mut first_four)
        .await
        .context("read protocol prefix")?;

    // Dual-protocol dispatch on the same QUIC/ALPN-h3 port:
    // - `GACL` prefix => native game-accel-rs client
    // - anything else => HTTP/3 Hysteria2 auth (Shadowrocket / Clash / sing-box) or HTTP/3 masquerade
    if &first_four != AUTH_MAGIC {
        return hy2::handle_hy2_connection(
            conn,
            first_four,
            auth_send,
            auth_recv,
            state,
            panel_route,
            masquerade_dir,
        )
        .await;
    }

    let client_token = match read_auth_request_after_magic(&mut auth_recv).await {
        Ok(t) => t,
        Err(e) => {
            let _ = auth_send.write_all(&[AUTH_ERR]).await;
            let _ = auth_send.finish();
            return Err(e);
        }
    };

    let client_ip = conn.remote_address().ip().to_string();
    let ticket = match state.authenticate_token(&client_token) {
        Ok(t) => t,
        Err(e) => {
            let _ = auth_send.write_all(&[AUTH_ERR]).await;
            let _ = auth_send.finish();
            state.record_access(AccessLogRecord {
                link_id: String::new(),
                link_name: "未授权客户端".to_string(),
                client_ip,
                proto: "AUTH".to_string(),
                root_domain: "-".to_string(),
                target: format!("{e:#}"),
                tx_bytes: 0,
                rx_bytes: 0,
                duration_ms: 0,
                outcome: AccessOutcome::Denied,
            });
            conn.close(0u32.into(), b"unauthorized");
            return Err(e);
        }
    };

    let Some(_conn_guard) = state.register_conn(&ticket, conn.clone()) else {
        conn.close(0u32.into(), b"revoked");
        anyhow::bail!("link '{}' revoked before registration", ticket.link_name);
    };
    let lane_cc = protocol::brutal::configure_server_conn_cc(&conn);
    auth_send.write_all(&[AUTH_OK]).await?;
    let _ = auth_send.finish();
    info!(
        "client {} authenticated as link '{}' ({}, cc={:?})",
        conn.remote_address(),
        ticket.link_name,
        ticket.link_id,
        lane_cc
    );

    let ctx = Arc::new(StreamContext {
        counters: ticket.counters.clone(),
        state,
        link_id: ticket.link_id.clone(),
        link_name: ticket.link_name.clone(),
        client_ip,
        panel_route,
    });

    // UDP Full Cone NAT loop over QUIC Datagrams (single connection-scoped dup pacer)
    let pacer = UdpDupPacer::spawn(conn.clone());
    let nat = Arc::new(FullConeNat::new(conn.clone(), pacer, ctx.clone()));
    let dgram_conn = conn.clone();
    // Domain targets may block on DNS; they are moved off the receive loop so one slow
    // lookup cannot stall every IP-targeted (game) flow, with bounded concurrency.
    let resolve_slots = Arc::new(tokio::sync::Semaphore::new(32));
    let dgram_task = tokio::spawn(async move {
        while let Ok(data) = dgram_conn.read_datagram().await {
            let needs_resolve = data.get(5) == Some(&ATYP_DOMAIN);
            if needs_resolve {
                match resolve_slots.clone().try_acquire_owned() {
                    Ok(permit) => {
                        let nat = nat.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = nat.handle_datagram(data).await {
                                warn!("udp datagram error: {:#}", e);
                            }
                        });
                    }
                    Err(_) => {
                        warn!("dropping domain-targeted udp datagram: dns resolve queue full");
                    }
                }
            } else if let Err(e) = nat.handle_datagram(data).await {
                warn!("udp datagram error: {:#}", e);
            }
        }
    });

    // Accept TCP proxy streams over QUIC Streams
    while let Ok((send, recv)) = conn.accept_bi().await {
        let stream_ctx = ctx.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_tcp_stream(send, recv, &stream_ctx).await {
                warn!("tcp stream error: {:#}", e);
            }
        });
    }

    dgram_task.abort();
    Ok(())
}

async fn handle_tcp_stream(
    mut quic_send: quinn::SendStream,
    mut quic_recv: quinn::RecvStream,
    ctx: &StreamContext,
) -> Result<()> {
    let started = Instant::now();
    let target = TargetAddr::read_tcp_open(&mut quic_recv).await?;
    let internal_panel_addr = ctx
        .panel_route
        .as_ref()
        .and_then(|route| route.resolve_target(&target));
    let is_internal_panel = internal_panel_addr.is_some();

    let host_port = target.to_host_port();
    let dial_target = internal_panel_addr
        .map(|a| a.to_string())
        .unwrap_or_else(|| host_port.clone());
    let (host_name, port, was_ip) = match &target {
        TargetAddr::Domain(h, p) => (h.clone(), *p, false),
        TargetAddr::Ip(addr) => (addr.ip().to_string(), addr.port(), true),
    };

    let dial_addr = internal_panel_addr
        .map(TargetAddr::Ip)
        .unwrap_or_else(|| target.clone());
    let tcp = match dns::connect_tcp(&dial_addr, TCP_CONNECT_TIMEOUT).await {
        Ok(s) => {
            quic_send.write_all(&[AUTH_OK]).await?;
            s
        }
        Err(e) => {
            let _ = quic_send.write_all(&[AUTH_ERR]).await;
            let _ = quic_send.finish();
            if !is_internal_panel {
                ctx.state.record_access(AccessLogRecord {
                    link_id: ctx.link_id.clone(),
                    link_name: ctx.link_name.clone(),
                    client_ip: ctx.client_ip.clone(),
                    proto: "TCP".to_string(),
                    root_domain: extract_root_domain(&host_name),
                    target: host_port,
                    tx_bytes: 0,
                    rx_bytes: 0,
                    duration_ms: started.elapsed().as_millis() as u64,
                    outcome: AccessOutcome::Error,
                });
            }
            return Err(e).with_context(|| format!("connect target {dial_target}"));
        }
    };

    splice_and_audit_tcp(
        quic_send,
        quic_recv,
        tcp,
        TcpAuditMeta {
            host_name,
            port,
            was_ip,
            is_internal_panel,
            started,
        },
        ctx,
    )
    .await
}

#[cfg(test)]
mod tests;
