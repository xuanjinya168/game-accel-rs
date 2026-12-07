pub(crate) mod anytls;
pub mod direct;
pub(crate) mod dns_msg;
pub mod error;
pub(crate) mod http_proxy;
#[cfg(target_os = "macos")]
pub mod macos_network;
#[cfg(all(not(target_os = "macos"), test))]
mod macos_network {
    pub(crate) mod resident;
}
pub mod netwatch;
pub(crate) mod quic;
pub mod relay;
pub mod rules;
pub mod socks5;
pub mod telemetry;
pub mod tun_mode;
pub(crate) mod tun_pkt;
pub mod tunnel;

pub use error::{ConnectError, classify};

pub use quic::{resolve_server_addr, resolve_server_addrs, validate_server_addr};

use crate::anytls::AnyTlsClient;
use crate::quic::{
    MAX_CONNECT_CANDIDATES, PROBE_TOTAL_TIMEOUT, attempt_plan, bind_tuned_udp_socket,
    build_client_config, race_candidates_within, unspecified_bind_for,
};
use crate::relay::{ClientStats, UdpDispatchMap};
use crate::rules::{
    CustomRulesCell, DomesticEgress, DomesticEgressCell, RouteModeCell, Router, RuleData,
};
use crate::socks5::{bind_mixed_proxy, serve_mixed_proxy};
use crate::telemetry::JitterEstimator;
use crate::tunnel::{TunnelSession, Tunnels};
use anyhow::{Context, Result};
use dashmap::DashMap;
use protocol::auth::{AUTH_OK, write_auth_request};
use protocol::frame::UdpFrame;
use protocol::hy2::{
    Hy2UdpReassembler, decode_hy2_udp_message, encode_h3_control_stream, header_val,
    parse_hy2_addr, read_h3_headers, write_h3_auth_request,
};
use protocol::pacer::UdpDupPacer;
use protocol::share::NodeProtocol;
use quinn::Endpoint;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::sync::{Mutex, mpsc, watch};
use tracing::{info, warn};

#[derive(Debug, Clone)]
pub struct UpstreamOptions {
    /// Server `IP:port`, `[IPv6]:port`, or `domain:port`.
    pub server: String,
    pub server_name: String,
    pub token: String,
    pub protocol: NodeProtocol,
    pub game_dup: bool,
    pub insecure: bool,
    /// Optional Brutal congestion-control rate cap in Mbps for the TCP lane only (0 = BBR).
    pub brutal_mbps: u32,
}

#[derive(Debug, Clone)]
pub struct ClientOptions {
    pub primary: UpstreamOptions,
    /// Optional domestic node. Only dialled when `domestic` is `Secondary`.
    pub secondary: Option<UpstreamOptions>,
    /// Where the domestic (CN) bucket goes: DIRECT or through the secondary tunnel.
    pub domestic: DomesticEgress,
    pub listen: SocketAddr,
    pub enable_tun: bool,
    /// Split-routing mode, shared live with the UI (applies to new connections).
    pub route_mode: Arc<RouteModeCell>,
    /// Highest-priority user custom split-routing rules, hot-reloadable from the UI.
    pub custom_rules: Arc<CustomRulesCell>,
    /// Optional directory whose `direct-list.txt` / `proxy-list.txt` / `geoip-cn.txt`
    /// override the embedded rule data.
    pub rules_dir: Option<std::path::PathBuf>,
}

struct QuicUpstream {
    tcp_conn: quinn::Connection,
    udp_conn: quinn::Connection,
    tcp_ep: Endpoint,
    udp_ep: Endpoint,
    // Keep HTTP/3 control streams & uni-stream drainers alive for the session lifetime.
    _tcp_authed: AuthedConn,
    _udp_authed: AuthedConn,
    _dgram_task: AbortOnDrop,
}

enum UpstreamTransport {
    Quic(Box<QuicUpstream>),
    AnyTls { client: Arc<AnyTlsClient> },
}

/// One established node: either dual QUIC lanes or a pooled AnyTLS TCP transport,
/// together with its tunnel session and underlying resources.
struct Upstream {
    tunnel: Arc<TunnelSession>,
    server_addr: SocketAddr,
    initial_rtt_ms: u64,
    transport: UpstreamTransport,
}

#[derive(Clone)]
enum RttHandle {
    Quic(quinn::Connection),
    AnyTls(Arc<AnyTlsClient>),
}

impl RttHandle {
    fn is_closed(&self) -> bool {
        match self {
            Self::Quic(c) => c.close_reason().is_some(),
            Self::AnyTls(c) => c.is_closed(),
        }
    }

    async fn sample_rtt_ms(&self, tick_index: u64) -> Option<u64> {
        match self {
            Self::Quic(c) => {
                if c.close_reason().is_some() {
                    None
                } else {
                    Some(c.rtt().as_millis() as u64)
                }
            }
            Self::AnyTls(c) => {
                if c.is_closed() {
                    return None;
                }
                // Heartbeat every 3s to keep TCP control link warm and measure live RTT
                // without unnecessary chatter on every 1s telemetry tick.
                if tick_index.is_multiple_of(3) {
                    c.refresh_rtt().await
                } else {
                    Some(c.rtt_ms())
                }
            }
        }
    }
}

impl Upstream {
    fn rtt_handle(&self) -> RttHandle {
        match &self.transport {
            UpstreamTransport::Quic(q) => RttHandle::Quic(q.udp_conn.clone()),
            UpstreamTransport::AnyTls { client } => RttHandle::AnyTls(client.clone()),
        }
    }

    fn spawn_watchdog<F>(&self, on_dead: F) -> AbortOnDrop
    where
        F: FnOnce(String) + Send + 'static,
    {
        match &self.transport {
            UpstreamTransport::Quic(q) => {
                let wd_tcp = q.tcp_conn.clone();
                let wd_udp = q.udp_conn.clone();
                AbortOnDrop(tokio::spawn(async move {
                    let reason = tokio::select! {
                        r = wd_tcp.closed() => format!("主隧道 QUIC TCP 通道已断开 ({r})"),
                        r = wd_udp.closed() => format!("主隧道 QUIC UDP 通道已断开 ({r})"),
                    };
                    on_dead(reason);
                }))
            }
            UpstreamTransport::AnyTls { client } => {
                let mut closed_rx = client.closed_rx();
                AbortOnDrop(tokio::spawn(async move {
                    loop {
                        if *closed_rx.borrow() {
                            break;
                        }
                        if closed_rx.changed().await.is_err() {
                            break;
                        }
                    }
                    on_dead("主隧道 AnyTLS 连接已断开".to_string());
                }))
            }
        }
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        match &self.transport {
            UpstreamTransport::Quic(q) => {
                q.tcp_conn.close(0u32.into(), b"client_shutdown");
                q.udp_conn.close(0u32.into(), b"client_shutdown");
                q.tcp_ep.close(0u32.into(), b"client_shutdown");
                q.udp_ep.close(0u32.into(), b"client_shutdown");
            }
            UpstreamTransport::AnyTls { client } => {
                client.close_all();
            }
        }
    }
}

pub(crate) struct AbortOnDrop(pub(crate) tokio::task::JoinHandle<()>);

fn format_candidates(candidates: &[SocketAddr]) -> String {
    match candidates {
        [one] => one.to_string(),
        many => format!(
            "[{}]",
            many.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Process-wide lock serializing local OS resources (mixed proxy listen port + Wintun adapter +
/// Windows system routes) across overlapping sessions during rapid node/mode switches.
fn local_session_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

async fn lock_local_session(
    mut shutdown: watch::Receiver<bool>,
) -> Option<tokio::sync::MutexGuard<'static, ()>> {
    tokio::select! {
        biased;
        _ = shutdown.wait_for(|stopped| *stopped) => None,
        guard = local_session_lock().lock() => Some(guard),
    }
}

#[cfg(target_os = "macos")]
pub async fn wait_for_macos_network_cleanup() {
    let _guard = local_session_lock().lock().await;
}

pub async fn run_client_with_shutdown(
    opts: ClientOptions,
    stats: Arc<ClientStats>,
    log_tx: Option<mpsc::UnboundedSender<String>>,
    ext_shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    #[cfg(target_os = "macos")]
    anyhow::ensure!(!opts.enable_tun, "macOS TUN 请从 GameAccel 应用授权启动");
    run_client(
        opts,
        stats,
        log_tx,
        ext_shutdown_rx,
        #[cfg(target_os = "macos")]
        None,
    )
    .await
}

#[cfg(target_os = "macos")]
pub async fn run_client_macos(
    mut opts: ClientOptions,
    stats: Arc<ClientStats>,
    log_tx: Option<mpsc::UnboundedSender<String>>,
    ext_shutdown_rx: watch::Receiver<bool>,
    mode: macos_network::Mode,
) -> Result<()> {
    opts.enable_tun = matches!(mode, macos_network::Mode::Tun);
    run_client(opts, stats, log_tx, ext_shutdown_rx, Some(mode)).await
}

async fn run_client(
    opts: ClientOptions,
    stats: Arc<ClientStats>,
    log_tx: Option<mpsc::UnboundedSender<String>>,
    mut ext_shutdown_rx: watch::Receiver<bool>,
    #[cfg(target_os = "macos")] macos_mode: Option<macos_network::Mode>,
) -> Result<()> {
    let emit = |msg: String| {
        info!("{}", msg);
        if let Some(tx) = &log_tx {
            let _ = tx.send(msg);
        }
    };

    // Internal shutdown flag raised by the caller's signal or by the QUIC connection dying,
    // so every data-plane task observes one consistent stop condition. `user_stopped` records
    // whether the caller requested the stop (as opposed to the primary tunnel / TUN / netwatch
    // tearing the session down), so callers like the CLI can tell clean user exit apart from
    // an involuntary primary-tunnel disconnect.
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let ext_shutdown_check = ext_shutdown_rx.clone();
    let user_stopped = Arc::new(std::sync::atomic::AtomicBool::new(
        *ext_shutdown_rx.borrow(),
    ));
    let _ext_shutdown_guard = {
        let tx = shutdown_tx.clone();
        let stopped = user_stopped.clone();
        AbortOnDrop(tokio::spawn(async move {
            loop {
                if *ext_shutdown_rx.borrow() {
                    break;
                }
                if ext_shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
            stopped.store(true, Ordering::Release);
            let _ = tx.send(true);
        }))
    };

    let _ = rustls::crypto::ring::default_provider().install_default();

    // New macOS handshakes and DNS must wait until old TUN routes have been withdrawn.
    #[cfg(target_os = "macos")]
    if matches!(macos_mode, Some(macos_network::Mode::SystemProxy { .. })) {
        macos_network::validate_system_proxy_bind_ip(opts.listen.ip()).map_err(|error| {
            ConnectError::NetworkControl {
                detail: format!("{error:#}"),
            }
        })?;
    }
    #[cfg(target_os = "macos")]
    let Some(_session_guard) = lock_local_session(shutdown_rx.clone()).await else {
        return Ok(());
    };
    // Primary and domestic-node handshakes run concurrently (only when in Dual mode).
    // Primary is mandatory; domestic is best-effort and degrades to DIRECT on failure.
    let want_secondary = opts.route_mode.get() == crate::rules::RouteMode::Dual
        && opts.secondary.is_some()
        && opts.domestic == DomesticEgress::Secondary;
    let secondary_opts = if want_secondary {
        opts.secondary.clone()
    } else {
        None
    };
    let mut primary_rx = shutdown_rx.clone();
    let mut secondary_rx = shutdown_rx.clone();
    let primary_log = log_tx.clone();
    let secondary_log = log_tx.clone();

    let (primary_res, secondary_res) = tokio::join!(
        connect_upstream(&opts.primary, &mut primary_rx, &primary_log, "主节点"),
        async move {
            match secondary_opts {
                Some(o) => {
                    connect_upstream(&o, &mut secondary_rx, &secondary_log, "国内节点").await
                }
                None => Ok(None),
            }
        },
    );

    let Some(primary) = primary_res? else {
        return Ok(());
    };
    if *shutdown_rx.borrow() {
        return Ok(());
    }

    // Wait for any previous session to finish tearing down its local listener, Wintun adapter,
    // and system routes before taking ownership of them. If superseded while waiting, exit
    // immediately without touching OS networking or emitting stale logs.
    #[cfg(not(target_os = "macos"))]
    let Some(_session_guard) = lock_local_session(shutdown_rx.clone()).await else {
        return Ok(());
    };
    if *shutdown_rx.borrow() {
        drop(primary);
        drop(secondary_res);
        return Ok(());
    }

    // A failed or dead domestic lane only downgrades the CN bucket to DIRECT.
    let mut domestic = if opts.route_mode.get() == crate::rules::RouteMode::Dual {
        opts.domestic
    } else {
        DomesticEgress::Direct
    };
    let secondary = match secondary_res {
        Ok(Some(up)) => Some(up),
        Ok(None) => {
            if domestic == DomesticEgress::Secondary {
                domestic = DomesticEgress::Direct;
            }
            None
        }
        Err(e) => {
            emit(format!("国内节点连接失败（{e:#}），国内流量回退直连"));
            domestic = DomesticEgress::Direct;
            None
        }
    };
    let domestic_cell = DomesticEgressCell::new(domestic);
    let listener = bind_mixed_proxy(opts.listen).await?;

    let initial_rtt = primary.initial_rtt_ms;
    stats
        .connected_at_unix
        .store(protocol::unix_now_secs(), Ordering::Relaxed);
    stats.rtt_ms.store(initial_rtt, Ordering::Relaxed);
    stats.jitter_tenths_ms.store(0, Ordering::Relaxed);
    stats.loss_bps.store(0, Ordering::Relaxed);
    stats.dup_active.store(false, Ordering::Relaxed);
    if let Some(sec) = &secondary {
        let sec_rtt = sec.initial_rtt_ms;
        stats.secondary_rtt_ms.store(sec_rtt, Ordering::Relaxed);
        stats.secondary_connected.store(true, Ordering::Relaxed);
    } else {
        stats.secondary_rtt_ms.store(0, Ordering::Relaxed);
        stats.secondary_connected.store(false, Ordering::Relaxed);
    }
    if opts.primary.protocol.is_tcp() {
        emit(format!(
            "主节点 AnyTLS (TCP) 隧道已连接并认证成功 [{}] ({}，初始 RTT {} ms)",
            opts.primary.protocol.label(),
            primary.server_addr,
            initial_rtt
        ));
    } else {
        emit(format!(
            "主节点双通道已连接并认证成功 [{}] ({}，游戏 UDP 通道初始 RTT {} ms)",
            opts.primary.protocol.label(),
            primary.server_addr,
            initial_rtt
        ));
    }
    if let Some(sec) = &secondary {
        emit(format!(
            "国内节点已连接 ({}，RTT {} ms)，国内流量将走该隧道",
            sec.server_addr, sec.initial_rtt_ms
        ));
    }

    // Primary watchdog: any lane death (idle timeout / server restart / network change noticed
    // by the socket before the 2s route watcher) tears the whole session down and records the
    // involuntary disconnect reason so CLI / callers never mistake it for a clean user stop.
    let baseline_fp = netwatch::route_fingerprint(primary.server_addr);
    let tunnel_lost: Arc<std::sync::Mutex<Option<String>>> = Arc::new(std::sync::Mutex::new(None));
    let _watchdog_guard = {
        let slot = tunnel_lost.clone();
        let watchdog_tx = shutdown_tx.clone();
        primary.spawn_watchdog(move |reason| {
            *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(reason);
            let _ = watchdog_tx.send(true);
        })
    };

    // Domestic lane death only downgrades NEW connections to DIRECT; the session survives.
    let _secondary_watchdog = secondary.as_ref().map(|sec| {
        let cell = domestic_cell.clone();
        let sec_stats = stats.clone();
        let log = log_tx.clone();
        sec.spawn_watchdog(move |_reason| {
            cell.set(DomesticEgress::Direct);
            sec_stats
                .secondary_connected
                .store(false, Ordering::Relaxed);
            sec_stats.secondary_rtt_ms.store(0, Ordering::Relaxed);
            let msg = "国内节点连接已断开，国内流量回退直连（仅影响新连接）".to_string();
            info!("{}", msg);
            if let Some(tx) = &log {
                let _ = tx.send(msg);
            }
        })
    });

    // Periodic 1s Link Health sampler (primary + optional secondary RTT)
    let rtt_primary = primary.rtt_handle();
    let rtt_secondary = secondary.as_ref().map(Upstream::rtt_handle);
    let rtt_stats = stats.clone();
    let rtt_pacer = primary.tunnel.pacer().cloned();
    let rtt_task = tokio::spawn(async move {
        let mut jitter_est = JitterEstimator::default();
        let _ = jitter_est.observe_rtt_ms(initial_rtt);
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let mut tick_index: u64 = 0;
        loop {
            tick.tick().await;
            tick_index = tick_index.wrapping_add(1);
            if rtt_primary.is_closed() {
                break;
            }
            if let Some(rtt) = rtt_primary.sample_rtt_ms(tick_index).await {
                let jitter_tenths = jitter_est.observe_rtt_ms(rtt);
                rtt_stats.rtt_ms.store(rtt, Ordering::Relaxed);
                rtt_stats
                    .jitter_tenths_ms
                    .store(jitter_tenths, Ordering::Relaxed);
            }
            if let Some(pacer) = &rtt_pacer {
                rtt_stats
                    .loss_bps
                    .store(pacer.loss_bps(), Ordering::Relaxed);
                rtt_stats
                    .dup_active
                    .store(pacer.is_dup_active(), Ordering::Relaxed);
            } else {
                rtt_stats.loss_bps.store(0, Ordering::Relaxed);
                rtt_stats.dup_active.store(false, Ordering::Relaxed);
            }
            if let Some(sec_handle) = &rtt_secondary
                && !sec_handle.is_closed()
                && let Some(sec_rtt) = sec_handle.sample_rtt_ms(tick_index).await
            {
                rtt_stats.secondary_rtt_ms.store(sec_rtt, Ordering::Relaxed);
            }
        }
    });

    let tunnels = Tunnels::new(
        primary.tunnel.clone(),
        secondary.as_ref().map(|sec| sec.tunnel.clone()),
    );

    // Split-routing tables (~140k entries) are parsed once per process, off the runtime.
    // Built before TUN starts: the mixed proxy and the TUN share one router + dialer.
    let rules_dir = opts.rules_dir.clone();
    let rule_data = tokio::task::spawn_blocking(move || RuleData::shared(rules_dir.as_deref()))
        .await
        .context("加载分流规则失败")?;
    let custom_count = opts.custom_rules.snapshot().len();
    emit(format!(
        "分流模式：{}（国内流量：{}；自定义规则 {} 条；{}）",
        opts.route_mode.get().label(),
        domestic_cell.get().label(),
        custom_count,
        rule_data.summary(),
    ));
    let router = Arc::new(Router::new(
        opts.route_mode.clone(),
        domestic_cell.clone(),
        opts.custom_rules.clone(),
        rule_data,
    ));

    // Optional TUN virtual NIC mode (runs alongside the local mixed proxy).
    // Both node server IPs are pinned to the physical gateway so node traffic
    // never re-enters the TUN.
    let mut server_ips = vec![primary.server_addr.ip()];
    if let Some(sec) = &secondary {
        server_ips.push(sec.server_addr.ip());
    }
    #[cfg(target_os = "macos")]
    let mut lease = if let Some(mode) = macos_mode {
        emit("正在等待 macOS 接管授权".to_string());
        let local_listen = listener.local_addr()?;
        let Some(lease) = macos_network::acquire(
            mode,
            local_listen,
            server_ips.clone(),
            tunnels.preferred_tun_mtu().max(1280),
            shutdown_rx.clone(),
        )
        .await
        .map_err(|error| ConnectError::NetworkControl {
            detail: format!("{error:#}"),
        })?
        else {
            return Ok(());
        };
        if matches!(mode, macos_network::Mode::SystemProxy { .. }) {
            let proxy_addr =
                macos_network::normalize_system_proxy_listen(local_listen).unwrap_or(local_listen);
            emit(format!("已开启 macOS 系统代理：{proxy_addr}"));
        }
        Some(lease)
    } else {
        None
    };
    #[cfg(target_os = "macos")]
    let mut tun_ready = None;
    let tun_handle = if opts.enable_tun {
        #[cfg(target_os = "macos")]
        let (device, ready) = {
            let (tx, rx) = tokio::sync::oneshot::channel();
            tun_ready = Some(rx);
            (lease.as_mut().and_then(|lease| lease.tun.take()), tx)
        };
        let tun_tunnels = tunnels.clone();
        let tun_stats = stats.clone();
        let tun_log_tx = log_tx.clone();
        let tun_shutdown = shutdown_rx.clone();
        let tun_shutdown_tx = shutdown_tx.clone();
        let tun_router = router.clone();
        let tun_err_tx = log_tx.clone();
        Some(tokio::spawn(async move {
            let res = tun_mode::run_tun_mode(
                #[cfg(not(target_os = "macos"))]
                server_ips,
                tun_tunnels,
                tun_stats,
                tun_router,
                tun_log_tx,
                tun_shutdown,
                #[cfg(target_os = "macos")]
                device,
                #[cfg(target_os = "macos")]
                ready,
            )
            .await;
            if let Err(e) = &res {
                warn!("TUN 模式异常: {e:#}");
                if let Some(tx) = &tun_err_tx {
                    let _ = tx.send(format!("TUN 模式异常: {e:#}"));
                }
                // Tear down the whole session instead of leaving a half-dead zombie where
                // the GUI stays green while TUN traffic is black-holed.
                let _ = tun_shutdown_tx.send(true);
            }
            res
        }))
    } else {
        None
    };

    // Proactive network-change watcher: a NIC switch / new local address / wake-from-sleep
    // tears the session down right away (instead of waiting for idle timeouts or TCP
    // keepalives on a black-holed path) and surfaces `ConnectError::NetworkChanged` so the
    // caller reconnects immediately with a fresh backoff budget.
    let net_change: Arc<std::sync::Mutex<Option<String>>> = Arc::new(std::sync::Mutex::new(None));
    let _net_watch_guard = {
        let slot = net_change.clone();
        let tx = shutdown_tx.clone();
        let log = log_tx.clone();
        let dest = primary.server_addr;
        AbortOnDrop(tokio::spawn(async move {
            let change = netwatch::wait_for_change(dest).await;
            let msg = format!("{}，正在主动断开并立即重连", change.describe());
            warn!("{msg}");
            if let Some(tx) = &log {
                let _ = tx.send(msg.clone());
            }
            *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg);
            let _ = tx.send(true);
        }))
    };

    #[cfg(target_os = "macos")]
    let ready = match tun_ready {
        Some(ready) => ready.await.is_ok(),
        None => true,
    };
    #[cfg(not(target_os = "macos"))]
    let ready = true;
    if ready && !*shutdown_rx.borrow() {
        stats.connected.store(true, Ordering::Relaxed);
    }

    let proxy = serve_mixed_proxy(
        listener,
        tunnels.clone(),
        stats.clone(),
        router,
        log_tx.clone(),
        shutdown_rx.clone(),
    );
    #[cfg(target_os = "macos")]
    let res = if let Some(lease) = &lease {
        tokio::select! {
            biased;
            result = proxy => result,
            error = lease.unexpected_exit() => Err(ConnectError::NetworkChanged { detail: error.to_string() }.into()),
        }
    } else {
        proxy.await
    };
    #[cfg(not(target_os = "macos"))]
    let res = proxy.await;

    // Listener bind failure or shutdown: also stop TUN before awaiting its handle,
    // otherwise a failed mixed-proxy bind would block here forever.
    let _ = shutdown_tx.send(true);
    let is_user_stop = user_stopped.load(Ordering::Acquire) || *ext_shutdown_check.borrow();

    // Stop watchdogs before tearing down upstreams so our own `drop(primary)` never
    // populates `tunnel_lost`.
    drop(_watchdog_guard);
    drop(_net_watch_guard);

    // Await TUN cleanup and gather any fatal TUN error.
    let tun_err = match tun_handle {
        Some(handle) => match handle.await {
            Ok(Err(e)) => Some(e),
            _ => None,
        },
        None => None,
    };
    #[cfg(target_os = "macos")]
    let cleanup_error = if let Some(lease) = lease {
        match lease.finish().await {
            Ok(()) => {
                emit("macOS 网络设置已恢复".to_string());
                None
            }
            Err(error) => {
                emit(format!("恢复 macOS 网络设置时遇到问题：{error:#}"));
                Some(error)
            }
        }
    } else {
        None
    };
    let net_changed = net_change.lock().unwrap_or_else(|e| e.into_inner()).take();
    let primary_lost = tunnel_lost.lock().unwrap_or_else(|e| e.into_inner()).take();
    let cur_fp = if !is_user_stop && primary_lost.is_some() {
        netwatch::route_fingerprint(primary.server_addr)
    } else {
        None
    };
    let res = resolve_session_exit(
        is_user_stop,
        res,
        tun_err,
        net_changed,
        primary_lost,
        baseline_fp,
        cur_fp,
    );

    rtt_task.abort();
    // Dropping the upstreams aborts their datagram tasks and closes conns + endpoints.
    drop(primary);
    drop(secondary);
    stats.reset();
    emit("连接已断开".to_string());
    #[cfg(target_os = "macos")]
    if let Some(error) = cleanup_error {
        return Err(ConnectError::NetworkCleanup {
            detail: format!("{error:#}"),
        }
        .into());
    }
    res
}

pub(crate) fn resolve_session_exit(
    is_user_stop: bool,
    proxy_res: Result<()>,
    tun_err: Option<anyhow::Error>,
    net_change: Option<String>,
    tunnel_lost: Option<String>,
    baseline_fp: Option<std::net::IpAddr>,
    current_fp: Option<std::net::IpAddr>,
) -> Result<()> {
    if is_user_stop {
        return Ok(());
    }
    if let Some(detail) = net_change {
        return Err(ConnectError::NetworkChanged { detail }.into());
    }
    // Primary tunnel death is the root cause even if TUN also reported a task-exit error while
    // tearing down, so CLI / GUI always observe `TunnelLost` (or `NetworkChanged`).
    if let Some(detail) = tunnel_lost {
        if current_fp.is_some() && current_fp != baseline_fp {
            let change = netwatch::NetChange::AddressChanged {
                from: baseline_fp,
                to: current_fp,
            };
            return Err(ConnectError::NetworkChanged {
                detail: format!("{}（{detail}）", change.describe()),
            }
            .into());
        }
        return Err(ConnectError::TunnelLost { detail }.into());
    }
    let mut res = proxy_res;
    if let Some(tun_err) = tun_err
        && res.is_ok()
    {
        res = Err(tun_err);
    }
    res
}

/// Establishes upstream transport (`QUIC` dual lanes or `AnyTLS` TCP session pool) for one node.
/// Returns `Ok(None)` when shutdown was requested while handshaking (the caller should stop silently).
async fn connect_upstream(
    opts: &UpstreamOptions,
    shutdown_rx: &mut watch::Receiver<bool>,
    log_tx: &Option<mpsc::UnboundedSender<String>>,
    label: &str,
) -> Result<Option<Upstream>> {
    if opts.protocol == NodeProtocol::AnyTls {
        return connect_anytls_upstream(opts, shutdown_rx, log_tx, label).await;
    }

    let note = |msg: String| {
        info!("{}", msg);
        if let Some(tx) = log_tx {
            let _ = tx.send(msg);
        }
    };

    let candidates = tokio::select! {
        _ = shutdown_rx.changed() => return Ok(None),
        res = resolve_server_addrs(&opts.server) => res?,
    };

    // Dual-lane QUIC architecture:
    // - `tcp_ep` / `tcp_conn`: carries bulk TCP streams (web, video, downloads)
    // - `udp_ep` / `udp_conn`: carries ONLY game/voice UDP datagrams on its own socket & cwnd,
    //   preventing TCP downloads or BBR ProbeRTT from bloating game ping or falsely triggering dual-send.
    let tcp_config = build_client_config(opts.insecure, false, opts.brutal_mbps)?;
    let udp_config = build_client_config(opts.insecure, true, 0)?;

    // Endpoints are bound per address family (an IPv4 socket cannot reach an IPv6 node), and
    // rebuilt only when failing over to a candidate of the other family.
    let make_endpoints = |server: SocketAddr| -> Result<(Endpoint, Endpoint)> {
        let bind_addr = unspecified_bind_for(server);
        let mut tcp_ep = Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            bind_tuned_udp_socket(bind_addr, 8 * 1024 * 1024)?,
            Arc::new(quinn::TokioRuntime),
        )?;
        tcp_ep.set_default_client_config(tcp_config.clone());
        let mut udp_ep = Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            bind_tuned_udp_socket(bind_addr, 2 * 1024 * 1024)?,
            Arc::new(quinn::TokioRuntime),
        )?;
        udp_ep.set_default_client_config(udp_config.clone());
        Ok((tcp_ep, udp_ep))
    };

    let close_endpoints = |tcp_ep: &Endpoint, udp_ep: &Endpoint, reason: &[u8]| {
        tcp_ep.close(0u32.into(), reason);
        udp_ep.close(0u32.into(), reason);
    };

    let cc_label = if opts.brutal_mbps > 0 {
        format!("TCP=Brutal {}M / UDP=BBR", opts.brutal_mbps.clamp(1, 1000))
    } else {
        "TCP/UDP 拥塞隔离".to_string()
    };
    note(format!(
        "正在建立{label}双通道连接 [{}] quic://{} -> {} (SNI={}，{})...",
        opts.protocol.label(),
        opts.server,
        format_candidates(&candidates),
        opts.server_name,
        cc_label
    ));

    // Parallel Handshake + Auth for both lanes with 8s per-attempt timeout, instant cancel.
    // Each timeout / network error fails over to the next resolved candidate address
    // (IPv4 first, IPv6 fallback); a single-address node still gets one automatic retry.
    const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
    let plan = attempt_plan(&candidates, 2, MAX_CONNECT_CANDIDATES);
    let total_attempts = plan.len();

    let mut endpoints: Option<(Endpoint, Endpoint)> = None;
    let mut connected = None;
    let mut last_err = None;

    for (idx, server_addr) in plan.into_iter().enumerate() {
        let attempt = idx + 1;
        if *shutdown_rx.borrow() {
            if let Some((t, u)) = &endpoints {
                close_endpoints(t, u, b"cancelled");
            }
            return Ok(None);
        }
        if attempt > 1 {
            note(format!(
                "{label}握手/鉴权失败，正在重试 {server_addr} ({attempt}/{total_attempts})..."
            ));
        }

        let family_matches = endpoints.as_ref().is_some_and(|(t, _)| {
            t.local_addr()
                .is_ok_and(|a| a.is_ipv6() == server_addr.is_ipv6())
        });
        if !family_matches {
            if let Some((t, u)) = endpoints.take() {
                close_endpoints(&t, &u, b"failover");
            }
            match make_endpoints(server_addr) {
                Ok(pair) => endpoints = Some(pair),
                Err(e) => {
                    last_err = Some(e.context(format!("为 {server_addr} 创建本地 UDP 套接字失败")));
                    continue;
                }
            }
        }
        let (tcp_endpoint, udp_endpoint) = endpoints.as_ref().expect("endpoints present");

        let attempt_fut = async {
            let (tcp_authed, udp_authed) = tokio::try_join!(
                connect_and_auth(
                    tcp_endpoint,
                    server_addr,
                    &opts.server_name,
                    &opts.token,
                    opts.protocol,
                ),
                connect_and_auth(
                    udp_endpoint,
                    server_addr,
                    &opts.server_name,
                    &opts.token,
                    opts.protocol,
                ),
            )?;
            Ok::<(AuthedConn, AuthedConn), anyhow::Error>((tcp_authed, udp_authed))
        };

        let outcome = tokio::select! {
            _ = shutdown_rx.changed() => {
                close_endpoints(tcp_endpoint, udp_endpoint, b"cancelled");
                return Ok(None);
            }
            res = tokio::time::timeout(HANDSHAKE_TIMEOUT, attempt_fut) => res,
        };

        match outcome {
            Ok(Ok(pair)) => {
                connected = Some((server_addr, pair));
                break;
            }
            Ok(Err(e)) => {
                if !classify(&e).is_retryable() {
                    close_endpoints(tcp_endpoint, udp_endpoint, b"auth_failed");
                    return Err(e);
                }
                last_err = Some(e.context(format!("连接 {server_addr} 失败")));
            }
            Err(_) => {
                last_err = Some(anyhow::anyhow!(
                    "QUIC 握手或鉴权超时 ({server_addr})（请检查网络、UDP 端口，或先关闭其他代理软件的 TUN 避免流量套娃/冲突）"
                ));
            }
        }
    }

    let Some((tcp_endpoint, udp_endpoint)) = endpoints else {
        return Err(last_err.unwrap_or_else(|| anyhow::anyhow!("连接失败")));
    };
    let Some((server_addr, (tcp_authed, udp_authed))) = connected else {
        close_endpoints(&tcp_endpoint, &udp_endpoint, b"connect_failed");
        return Err(last_err.unwrap_or_else(|| anyhow::anyhow!("连接失败")));
    };
    let tcp_conn = tcp_authed.conn.clone();
    let udp_conn = udp_authed.conn.clone();

    if *shutdown_rx.borrow() {
        tcp_conn.close(0u32.into(), b"cancelled");
        udp_conn.close(0u32.into(), b"cancelled");
        close_endpoints(&tcp_endpoint, &udp_endpoint, b"cancelled");
        return Ok(None);
    }

    // Dedicated UDP duplicate pacer: samples loss ONLY on `udp_conn`, immune to TCP BBR loss
    let pacer = UdpDupPacer::spawn(udp_conn.clone());

    // Background QUIC Datagram receiver on dedicated UDP lane -> dispatch by flow_id
    let udp_dispatch: UdpDispatchMap = Arc::new(DashMap::new());
    let dgram_task = {
        let dispatch = udp_dispatch.clone();
        let dgram_conn = udp_conn.clone();
        let dgram_proto = opts.protocol;
        AbortOnDrop(tokio::spawn(async move {
            let mut hy2_reasm = Hy2UdpReassembler::default();
            while let Ok(raw) = dgram_conn.read_datagram().await {
                match dgram_proto {
                    NodeProtocol::Gacl => match UdpFrame::decode(raw) {
                        Ok(frame) => {
                            if let Some(tx) = dispatch.get(&frame.flow_id) {
                                let _ = tx.try_send(frame);
                            }
                        }
                        Err(e) => warn!("invalid udp frame from server: {:#}", e),
                    },
                    NodeProtocol::Hysteria2 => match decode_hy2_udp_message(&raw) {
                        Ok(msg) => {
                            if let Some((sid, pid, addr_str, payload)) = hy2_reasm.push(msg) {
                                match parse_hy2_addr(&addr_str) {
                                    Ok(addr) => {
                                        let flow_id = sid as u16;
                                        if let Some(tx) = dispatch.get(&flow_id) {
                                            let _ = tx.try_send(UdpFrame {
                                                flow_id,
                                                seq: pid,
                                                flags: 0,
                                                addr,
                                                payload,
                                            });
                                        }
                                    }
                                    Err(e) => warn!("invalid hy2 udp addr from server: {:#}", e),
                                }
                            }
                        }
                        Err(e) => warn!("invalid hy2 udp datagram from server: {:#}", e),
                    },
                    NodeProtocol::AnyTls => {}
                }
            }
        }))
    };

    let initial_rtt_ms = udp_conn.rtt().as_millis() as u64;
    let tunnel = TunnelSession::new_quic(
        tcp_conn.clone(),
        udp_conn.clone(),
        pacer,
        udp_dispatch,
        opts.protocol,
        opts.game_dup,
    );

    Ok(Some(Upstream {
        tunnel,
        server_addr,
        initial_rtt_ms,
        transport: UpstreamTransport::Quic(Box::new(QuicUpstream {
            tcp_conn,
            udp_conn,
            tcp_ep: tcp_endpoint,
            udp_ep: udp_endpoint,
            _tcp_authed: tcp_authed,
            _udp_authed: udp_authed,
            _dgram_task: dgram_task,
        })),
    }))
}

async fn connect_anytls_upstream(
    opts: &UpstreamOptions,
    shutdown_rx: &mut watch::Receiver<bool>,
    log_tx: &Option<mpsc::UnboundedSender<String>>,
    label: &str,
) -> Result<Option<Upstream>> {
    let note = |msg: String| {
        info!("{}", msg);
        if let Some(tx) = log_tx {
            let _ = tx.send(msg);
        }
    };

    let candidates = tokio::select! {
        _ = shutdown_rx.changed() => return Ok(None),
        res = resolve_server_addrs(&opts.server) => res?,
    };

    note(format!(
        "正在建立{label} AnyTLS (TCP) 连接 [AnyTLS] tls://{} -> {} (SNI={}，会话池复用)...",
        opts.server,
        format_candidates(&candidates),
        opts.server_name
    ));

    const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
    let plan = attempt_plan(&candidates, 2, MAX_CONNECT_CANDIDATES);
    let total_attempts = plan.len();

    let mut connected = None;
    let mut last_err = None;

    for (idx, server_addr) in plan.into_iter().enumerate() {
        let attempt = idx + 1;
        if *shutdown_rx.borrow() {
            return Ok(None);
        }
        if attempt > 1 {
            note(format!(
                "{label} AnyTLS 握手失败，正在重试 {server_addr} ({attempt}/{total_attempts})..."
            ));
        }
        let outcome = tokio::select! {
            _ = shutdown_rx.changed() => return Ok(None),
            res = tokio::time::timeout(
                HANDSHAKE_TIMEOUT,
                AnyTlsClient::connect(server_addr, &opts.server_name, &opts.token, opts.insecure),
            ) => res,
        };
        match outcome {
            Ok(Ok(pair)) => {
                connected = Some((server_addr, pair));
                break;
            }
            Ok(Err(e)) => {
                if !classify(&e).is_retryable() {
                    return Err(e);
                }
                last_err = Some(e.context(format!("连接 {server_addr} 失败")));
            }
            Err(_) => {
                last_err = Some(anyhow::anyhow!(
                    "AnyTLS (TCP) 握手或鉴权超时 ({server_addr})（请检查网络、TCP 端口或 SNI/证书设置）"
                ));
            }
        }
    }

    let Some((server_addr, (client, initial_rtt_ms))) = connected else {
        return Err(last_err.unwrap_or_else(|| anyhow::anyhow!("AnyTLS 连接失败")));
    };
    if *shutdown_rx.borrow() {
        client.close_all();
        return Ok(None);
    }

    let udp_dispatch: UdpDispatchMap = Arc::new(DashMap::new());
    let tunnel = TunnelSession::new_anytls(client.clone(), udp_dispatch);
    Ok(Some(Upstream {
        tunnel,
        server_addr,
        initial_rtt_ms,
        transport: UpstreamTransport::AnyTls { client },
    }))
}

struct AuthedConn {
    conn: quinn::Connection,
    _h3_ctrl: Option<quinn::SendStream>,
    _h3_uni_drain: Option<AbortOnDrop>,
}

async fn connect_and_auth(
    endpoint: &Endpoint,
    server: SocketAddr,
    server_name: &str,
    token: &str,
    protocol: NodeProtocol,
) -> Result<AuthedConn> {
    let conn = endpoint
        .connect(server, server_name)?
        .await
        .context("QUIC 握手失败")?;

    match protocol {
        NodeProtocol::Gacl => {
            let (mut auth_send, mut auth_recv) = conn.open_bi().await.context("打开鉴权流失败")?;
            write_auth_request(&mut auth_send, token)
                .await
                .context("发送鉴权请求失败")?;
            let _ = auth_send.finish();
            let resp = auth_recv.read_u8().await.context("读取鉴权响应失败")?;
            if resp != AUTH_OK {
                conn.close(0u32.into(), b"auth_failed");
                return Err(ConnectError::AuthRejected {
                    detail: format!("服务端拒绝鉴权 (code={resp})"),
                }
                .into());
            }
            Ok(AuthedConn {
                conn,
                _h3_ctrl: None,
                _h3_uni_drain: None,
            })
        }
        NodeProtocol::Hysteria2 => {
            // 1. Open HTTP/3 client control stream (empty SETTINGS) and keep it open.
            let mut ctrl_send = conn.open_uni().await.context("打开 HTTP/3 控制流失败")?;
            ctrl_send
                .write_all(&encode_h3_control_stream())
                .await
                .context("发送 HTTP/3 SETTINGS 失败")?;

            // Drain server's unidirectional HTTP/3 control / QPACK streams.
            let uni_conn = conn.clone();
            let uni_drain = AbortOnDrop(tokio::spawn(async move {
                while let Ok(mut uni) = uni_conn.accept_uni().await {
                    tokio::spawn(async move {
                        let mut sink = [0u8; 512];
                        while let Ok(Some(n)) = uni.read(&mut sink).await {
                            if n == 0 {
                                break;
                            }
                        }
                    });
                }
            }));

            // 2. Send HTTP/3 POST /auth with `hysteria-auth` header.
            let (mut auth_send, mut auth_recv) =
                conn.open_bi().await.context("打开 Hy2 鉴权流失败")?;
            write_h3_auth_request(&mut auth_send, token, "game-accel-hy2-client")
                .await
                .context("发送 Hy2 鉴权请求失败")?;
            let _ = auth_send.finish();

            let headers = read_h3_headers(&mut auth_recv)
                .await
                .context("读取 Hy2 鉴权响应失败")?;
            let status = header_val(&headers, ":status").unwrap_or("unknown");
            if status != "233" {
                conn.close(0u32.into(), b"auth_failed");
                return Err(ConnectError::AuthRejected {
                    detail: format!("服务端拒绝鉴权 (Hy2 HTTP/3 status={status})"),
                }
                .into());
            }
            Ok(AuthedConn {
                conn,
                _h3_ctrl: Some(ctrl_send),
                _h3_uni_drain: Some(uni_drain),
            })
        }
        NodeProtocol::AnyTls => anyhow::bail!("AnyTLS does not use QUIC connect_and_auth"),
    }
}

/// Probe a node with a real handshake + token authentication (4s timeout)
/// and return the measured RTT in milliseconds. Supports `GACL`, `Hysteria2`, and `AnyTLS`.
pub async fn probe_node_rtt(
    server: &str,
    server_name: &str,
    token: &str,
    insecure: bool,
    protocol: NodeProtocol,
) -> Result<u64> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    if protocol == NodeProtocol::AnyTls {
        return anytls::probe_anytls_rtt(server, server_name, token, insecure).await;
    }

    let client_config = build_client_config(insecure, true, 0)?;

    struct EndpointGuard(Endpoint);
    impl Drop for EndpointGuard {
        fn drop(&mut self) {
            self.0.close(0u32.into(), b"probe_done");
        }
    }

    let deadline = tokio::time::Instant::now() + PROBE_TOTAL_TIMEOUT;
    let candidates = tokio::time::timeout_at(deadline, resolve_server_addrs(server))
        .await
        .context("测速超时 (>4s)")??;
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());

    // Same candidate list as the real connect: even after slow DNS and 3 black-holed IPs,
    // `race_candidates_within` spaces attempts inside `remaining` so the 4th IP still runs.
    race_candidates_within(&candidates, remaining, |server_addr| {
        let client_config = client_config.clone();
        async move {
            let mut endpoint = Endpoint::client(unspecified_bind_for(server_addr))?;
            endpoint.set_default_client_config(client_config);
            let ep_guard = EndpointGuard(endpoint);
            let authed =
                connect_and_auth(&ep_guard.0, server_addr, server_name, token, protocol).await?;
            let rtt_ms = authed.conn.rtt().as_millis() as u64;
            authed.conn.close(0u32.into(), b"probe_done");
            Ok::<u64, anyhow::Error>(rtt_ms)
        }
    })
    .await
}

#[cfg(test)]
mod tests;
