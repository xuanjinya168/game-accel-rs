//! 核心的 QUIC/UDP 和 HTTP/3 Hysteria2 服务端库，以及 Web 管理面板的边界。
//! 结构参考《Zero To Production in Rust》（Palmieri）和《整洁架构》（Martin）：
//! `lib.rs` 暴露内聚的服务端编排和领域服务，方便黑盒测试，
//! `main.rs` 只做薄的命令行配置适配。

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
/// 拼接的 TCP 流在另一方向到达 EOF 之后，剩下的方向强制执行的空闲超时
/// （避免半关闭的僵尸文件描述符耗尽）。
const HALF_CLOSE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// 从命令行二进制传进服务端引擎的、已校验的运行时选项。
#[derive(Debug, Clone)]
pub struct ServerOptions {
    pub listen: SocketAddr,
    pub tcp_listen: Option<SocketAddr>,
    pub tcp_fallback: Option<SocketAddr>,
    pub panel_listen: String,
    pub data_file: PathBuf,
    /// 默认链接的种子令牌，只在 `data_file` 还不存在时使用
    /// （`None` 表示生成一个随机的）。
    pub token: Option<String>,
    /// 初始管理员密码，只在 `data_file` 还不存在时使用。
    pub panel_pass: Option<String>,
    pub public_host: String,
    pub sni: String,
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    pub dev_domain: String,
    pub masquerade_dir: Option<PathBuf>,
    pub brutal_mbps: u32,
}

/// 把已认证、只走隧道的面板别名（`panel.gacl.local`、`198.18.0.1`，
/// 或 `public_host:panel_port` / `sni:panel_port`）映射到回环上的 Web 管理面板，
/// 这样 9090 端口不必暴露到公网。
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

/// 按连接的已认证身份和记账上下文，在单条客户端连接的全部 TCP 流和 UDP NAT 会话之间共享。
pub(crate) struct StreamContext {
    pub(crate) counters: Arc<LiveCounters>,
    pub(crate) state: Arc<AppState>,
    pub(crate) link_id: String,
    pub(crate) link_name: String,
    pub(crate) client_ip: String,
    pub(crate) panel_route: Option<Arc<PanelRoute>>,
}

/// 按流的目标元数据，给共用的零停顿 TCP 拼接和审计辅助函数用。
pub(crate) struct TcpAuditMeta {
    pub(crate) host_name: String,
    pub(crate) port: u16,
    pub(crate) was_ip: bool,
    pub(crate) is_internal_panel: bool,
    pub(crate) started: Instant,
}

/// 共用的零停顿双向 TCP 拼接，以及首包协议和 SNI 嗅探，
/// `GACL`、`Hysteria2` 和 `AnyTLS` 流都用它。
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

    // 立刻启动反向管道（服务端到客户端），这样服务端先说话的协议
    // （SSH、MySQL、游戏横幅）嗅探延迟为零，并按块实时计字节。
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

    // 正向管道（客户端到服务端）：顺手嗅探客户端的第一块，
    // 不堵住 `s2c`，也不加任何超时延迟，然后实时按流计数。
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

/// 拉起持久状态、后台配额和持久化工作、可选的 Web 管理面板、
/// 可选的 AnyTLS TCP 监听，以及主双协议（`GACL` 加 `Hysteria2`）QUIC 接受循环。
/// 收到 `SIGINT` 或 Unix `SIGTERM` 时优雅退出并立即刷盘流量统计。
pub async fn run_server(opts: ServerOptions) -> Result<()> {
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });
    run_server_with_shutdown(opts, shutdown_rx).await
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => info!("received SIGINT, shutting down gracefully"),
                    _ = sigterm.recv() => info!("received SIGTERM, shutting down gracefully"),
                }
            }
            Err(e) => {
                warn!("failed to install SIGTERM handler: {e}");
                let _ = tokio::signal::ctrl_c().await;
                info!("received SIGINT, shutting down gracefully");
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        info!("received Ctrl-C, shutting down gracefully");
    }
}

async fn wait_shutdown_flag(rx: &mut tokio::sync::watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            break;
        }
        if rx.changed().await.is_err() {
            break;
        }
    }
}

/// 作用域退出时自动广播关闭并中止后台任务，避免 `run_server_with_shutdown` 提前 `Err` 返回或
/// `endpoint.accept()` 提前结束时遗留孤儿任务或挂起 `await`。
struct ShutdownGuard {
    inner_tx: tokio::sync::watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for ShutdownGuard {
    fn drop(&mut self) {
        let _ = self.inner_tx.send(true);
        for h in &self.tasks {
            h.abort();
        }
    }
}

/// 可控关闭版本的服务端编排入口（便于集成测试与优雅退出）。
pub async fn run_server_with_shutdown(
    opts: ServerOptions,
    mut ext_shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let (inner_shutdown_tx, mut shutdown_rx) =
        tokio::sync::watch::channel(*ext_shutdown_rx.borrow());
    let mut guard = ShutdownGuard {
        inner_tx: inner_shutdown_tx.clone(),
        tasks: Vec::new(),
    };
    {
        let tx = inner_shutdown_tx.clone();
        guard.tasks.push(tokio::spawn(async move {
            wait_shutdown_flag(&mut ext_shutdown_rx).await;
            let _ = tx.send(true);
        }));
    }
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

    // 每 15 秒持久化一次流量计数，并执行在线配额和到期检查
    let flush_state = state.clone();
    let mut flush_shutdown = shutdown_rx.clone();
    let flush_task = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(15));
        loop {
            tokio::select! {
                biased;
                _ = wait_shutdown_flag(&mut flush_shutdown) => break,
                _ = tick.tick() => {
                    flush_state.enforce_limits_and_kick();
                    if let Err(e) = flush_state.sync_and_save() {
                        warn!("failed to flush traffic counters: {:#}", e);
                    }
                }
            }
        }
    });
    let flush_abort = flush_task.abort_handle();

    // 可选的内置 Web 管理面板（默认 127.0.0.1:9090，已认证的隧道内可达）
    let panel_route = if !opts.panel_listen.eq_ignore_ascii_case("none") {
        let panel_addr: SocketAddr = opts
            .panel_listen
            .parse()
            .with_context(|| format!("invalid --panel-listen address: {}", opts.panel_listen))?;
        let panel_state = state.clone();
        let panel_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            if let Err(e) =
                panel::run_panel_server_with_shutdown(panel_addr, panel_state, panel_shutdown).await
            {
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

    // 可选的 AnyTLS TCP 监听，共用同一份证书、令牌、计数器和面板路由
    if let Some(tcp_listen) = opts.tcp_listen {
        let tcp_tls_config = build_tcp_tls_config(certs.clone(), key.clone_key())?;
        let anytls_opts = AnyTlsServerOptions {
            listen: tcp_listen,
            tls_config: tcp_tls_config,
            state: state.clone(),
            panel_route: panel_route.clone(),
            fallback_addr: opts.tcp_fallback,
            masquerade_dir: masquerade_dir.clone(),
            shutdown_rx: shutdown_rx.clone(),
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

    loop {
        let incoming = tokio::select! {
            biased;
            _ = wait_shutdown_flag(&mut shutdown_rx) => {
                info!("QUIC server shutting down, closing active connections and flushing state...");
                break;
            }
            inc = endpoint.accept() => match inc {
                Some(i) => i,
                None => break,
            },
        };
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

    let _ = inner_shutdown_tx.send(true);
    endpoint.close(0u32.into(), b"server_shutdown");
    state.kick_all_connections();
    // 给在途连接任务极短收尾窗口更新原子字节计数，再做最后一次刷盘。
    let _ = tokio::time::timeout(Duration::from_millis(200), endpoint.wait_idle()).await;
    if tokio::time::timeout(Duration::from_secs(2), flush_task)
        .await
        .is_err()
    {
        flush_abort.abort();
    }
    drop(guard);
    if let Err(e) = state.sync_and_save() {
        warn!("failed to flush traffic counters on shutdown: {:#}", e);
    } else {
        info!("server state flushed cleanly");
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

    // 在同一个 QUIC/ALPN-h3 端口上做双协议分发：
    // - `GACL` 前缀表示原生的 game-accel-rs 客户端
    // - 其他则是 HTTP/3 Hysteria2 认证（Shadowrocket / Clash / sing-box），或 HTTP/3 伪装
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

    // 在 QUIC 数据报上的 UDP 全锥 NAT 循环（这条连接共用一个副本节拍器）
    let pacer = UdpDupPacer::spawn(conn.clone());
    let nat = Arc::new(FullConeNat::new(conn.clone(), pacer, ctx.clone()));
    let dgram_conn = conn.clone();
    // 域名目标可能堵在 DNS 上；把它们挪出接收循环，这样一次慢查询
    // 不会拖住每一条以 IP 为目标的（游戏）流，并发有上限。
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

    // 在 QUIC 流上接受 TCP 代理流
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
