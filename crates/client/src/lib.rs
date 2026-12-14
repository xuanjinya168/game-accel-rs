pub(crate) mod anytls;
pub mod direct;
pub(crate) mod dns_msg;
pub mod error;
pub(crate) mod http_proxy;
#[cfg(any(target_os = "macos", test))]
mod macos_helper_log;
#[cfg(target_os = "macos")]
pub mod macos_network;
#[cfg(all(not(target_os = "macos"), test))]
mod macos_network {
    pub(crate) mod debounce;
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
    PROBE_TOTAL_TIMEOUT, bind_tuned_udp_socket, build_client_config, race_candidates,
    race_candidates_within, unspecified_bind_for,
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
    Hy2UdpReassembler, encode_h3_control_stream, header_val, parse_hy2_addr, read_h3_headers,
    write_h3_auth_request,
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
    /// 服务端地址，形如 `IP:port`、`[IPv6]:port` 或 `domain:port`。
    pub server: String,
    pub server_name: String,
    pub token: String,
    pub protocol: NodeProtocol,
    pub game_dup: bool,
    pub insecure: bool,
    /// 只给 TCP 车道用的可选 Brutal 拥塞控制速率上限，单位 Mbps（0 表示 BBR）。
    pub brutal_mbps: u32,
}

#[derive(Debug, Clone)]
pub struct ClientOptions {
    pub primary: UpstreamOptions,
    /// 可选的国内节点。只有 `domestic` 为 `Secondary` 时才会拨号。
    pub secondary: Option<UpstreamOptions>,
    /// 国内（CN）这一桶往哪走：直连，或走副隧道。
    pub domestic: DomesticEgress,
    pub listen: SocketAddr,
    pub enable_tun: bool,
    /// 分流模式，和界面实时共享（对新连接生效）。
    pub route_mode: Arc<RouteModeCell>,
    /// 最高优先级的用户自定义分流规则，可从界面热更新。
    pub custom_rules: Arc<CustomRulesCell>,
    /// 可选目录。里面的 `direct-list.txt` / `proxy-list.txt` / `geoip-cn.txt`
    /// 会覆盖内嵌的规则数据。
    pub rules_dir: Option<std::path::PathBuf>,
}

struct QuicUpstream {
    tcp_conn: quinn::Connection,
    udp_conn: quinn::Connection,
    _endpoints: DialEndpoints,
    // 会话存活期间，保持 HTTP/3 控制流和单向流排空任务活着。
    _tcp_authed: AuthedConn,
    _udp_authed: AuthedConn,
    _dgram_task: AbortOnDrop,
}

enum UpstreamTransport {
    Quic(Box<QuicUpstream>),
    AnyTls { client: Arc<AnyTlsClient> },
}

/// 一个已建立的节点：要么是双 QUIC 车道，要么是池化的 AnyTLS TCP 传输，
/// 外加它的隧道会话和底层资源。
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
                // 每 3 秒一次心跳，保持 TCP 控制链路温热并测量实时 RTT，
                // 不必在每个 1 秒遥测节拍上都多说话；若控制连接已意外断开则立刻触发静默恢复。
                if tick_index.is_multiple_of(3) || c.needs_control_recovery() {
                    c.refresh_rtt().await
                } else {
                    None // 缓存的 RTT 不能重复计入抖动估计。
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
                let client_reason = client.clone();
                AbortOnDrop(tokio::spawn(async move {
                    loop {
                        if *closed_rx.borrow() {
                            break;
                        }
                        if closed_rx.changed().await.is_err() {
                            break;
                        }
                    }
                    let msg = match client_reason.close_reason() {
                        Some(reason) => format!("主隧道 AnyTLS 连接已断开 ({reason})"),
                        None => "主隧道 AnyTLS 连接已断开".to_string(),
                    };
                    on_dead(msg);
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

/// 进程级锁，在快速切换节点或模式、会话重叠时，串行化本地操作系统资源
///（混合代理监听端口、Wintun 适配器、Windows 系统路由）。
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
    tracing::debug!("macOS 退出清理：等待上一个会话释放网络接管");
    let _guard = local_session_lock().lock().await;
    tracing::debug!("macOS 退出清理：上一个会话已释放网络接管");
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
    tracing::info!(?mode, "macOS 会话：启动客户端");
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

    // 内部关闭标志，由调用方信号或 QUIC 连接死亡拉起，
    // 让每个数据面任务看到同一个停止条件。`user_stopped` 记录
    // 是不是调用方要求停止（而不是主隧道、TUN 或网络监视把会话拆掉），
    // 这样 CLI 这类调用方能把用户主动退出和主隧道意外断开区分开。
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

    // 新的 macOS 握手和 DNS 必须等到旧的 TUN 路由已经撤掉。
    #[cfg(target_os = "macos")]
    if matches!(macos_mode, Some(macos_network::Mode::SystemProxy { .. })) {
        tracing::debug!(listen = %opts.listen, "macOS 会话：校验系统代理监听地址");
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
    // 主节点和国内节点的握手同时进行（仅双节点模式）。
    // 主节点是必须成功的；国内节点尽力而为，失败就降级成直连。
    let Some((primary, secondary_res)) =
        dial_session_upstreams(&opts, &shutdown_rx, &log_tx, &stats).await?
    else {
        return Ok(());
    };
    if *shutdown_rx.borrow() {
        return Ok(());
    }

    // 等上一个会话拆完它的本地监听、Wintun 适配器和系统路由，再接手这些资源。
    // 等待期间若已被取代，立刻退出，不碰操作系统网络，也不打过期日志。
    #[cfg(not(target_os = "macos"))]
    let Some(_session_guard) = lock_local_session(shutdown_rx.clone()).await else {
        return Ok(());
    };
    if *shutdown_rx.borrow() {
        drop(primary);
        drop(secondary_res);
        return Ok(());
    }

    // 国内车道失败或已死，只把中国这一桶降级成直连。
    let recoverable = secondary_res
        .as_ref()
        .err()
        .is_none_or(|e| classify(e).is_retryable());
    let secondary_opts = opts
        .secondary
        .clone()
        .filter(|_| opts.domestic == DomesticEgress::Secondary && recoverable);
    let (secondary, domestic_cell) = resolve_domestic_egress(&opts, secondary_res, &emit);
    let listener = bind_mixed_proxy(opts.listen).await?;

    let initial_rtt = primary.initial_rtt_ms;
    init_session_stats_and_logs(&opts, &stats, &primary, secondary.as_ref(), &emit);

    // 主节点看门狗：任一车道死亡（空闲超时、服务端重启，或套接字比 1 秒路由监视更早发现的网络变化）
    // 都会拆掉整个会话，并记下非主动断开的原因，这样 CLI 和调用方不会把它当成用户主动停止。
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

    let tunnels = Tunnels::with_secondary(
        primary.tunnel.clone(),
        secondary.as_ref().map(|sec| sec.tunnel.clone()),
        opts.domestic == DomesticEgress::Secondary
            && opts
                .secondary
                .as_ref()
                .is_some_and(|o| !o.protocol.is_tcp()),
    );

    // 分流表（大约 14 万条）每个进程只解析一次，不占运行时。
    // 在 TUN 启动前建好：混合代理和 TUN 共用同一个路由器和拨号器。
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

    // 可选的 TUN 虚拟网卡模式（和本地混合代理一起跑）。
    // 两个节点的服务端 IP 都绑到物理网关，节点流量不会再进 TUN。
    let mut server_ips = vec![primary.server_addr.ip()];
    if let Some(sec) = &secondary {
        server_ips.push(sec.server_addr.ip());
    }
    #[cfg(target_os = "macos")]
    let mut lease = if let Some(mode) = macos_mode {
        emit("正在等待 macOS 接管授权".to_string());
        let local_listen = listener.local_addr()?;
        tracing::debug!(
            ?mode,
            %local_listen,
            servers = ?server_ips,
            "macOS 会话：请求网络接管"
        );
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
        tracing::info!("macOS 会话：网络接管已建立");
        Some(lease)
    } else {
        None
    };
    let mut tun_ready = None;
    let tun_handle = if opts.enable_tun {
        let (ready, rx) = tokio::sync::oneshot::channel();
        tun_ready = Some(rx);
        #[cfg(target_os = "macos")]
        let device = lease.as_mut().and_then(|lease| lease.tun.take());
        Some(spawn_tun_task(
            #[cfg(not(target_os = "macos"))]
            server_ips,
            tunnels.clone(),
            stats.clone(),
            router.clone(),
            log_tx.clone(),
            shutdown_rx.clone(),
            shutdown_tx.clone(),
            #[cfg(target_os = "macos")]
            device,
            ready,
        ))
    } else {
        None
    };

    // 主动的网络变化监视：网卡切换、新的本地地址、从休眠唤醒，
    // 都会立刻拆掉会话（而不是在黑洞路径上等空闲超时或 TCP 保活），
    // 并抛出 `ConnectError::NetworkChanged`，让调用方用新的退避预算马上重连。
    let net_change: Arc<std::sync::Mutex<Option<String>>> = Arc::new(std::sync::Mutex::new(None));
    let _net_watch_guard = spawn_netwatch_guard(
        primary.server_addr,
        baseline_fp,
        net_change.clone(),
        shutdown_tx.clone(),
        log_tx.clone(),
    );

    if !publish_ready(tun_ready, &stats, &shutdown_rx).await {
        let _ = shutdown_tx.send(true);
    }
    let monitor = SecondaryMonitor {
        opts: secondary_opts,
        mode: opts.route_mode.clone(),
        tunnels: tunnels.clone(),
        domestic: domestic_cell,
        stats: stats.clone(),
        log: log_tx.clone(),
    };
    let mut rtt_task = spawn_rtt_sampler(
        &primary,
        stats.clone(),
        initial_rtt,
        monitor.run(secondary, shutdown_rx.clone()),
    );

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
            error = lease.unexpected_exit() => {
                warn!("macOS 会话：网络助手已退出或网络服务已变更: {error}");
                Err(ConnectError::NetworkChanged { detail: error.to_string() }.into())
            }
        }
    } else {
        proxy.await
    };
    #[cfg(not(target_os = "macos"))]
    let res = proxy.await;

    // 监听绑定失败或关闭时，也要先停 TUN 再等它的句柄，
    // 否则混合代理绑定失败会在这里永远堵住。
    let _ = shutdown_tx.send(true);
    let is_user_stop = user_stopped.load(Ordering::Acquire) || *ext_shutdown_check.borrow();

    // 拆上游之前先停看门狗，这样我们自己的 `drop(primary)` 不会去填 `tunnel_lost`。
    drop(_watchdog_guard);
    drop(_net_watch_guard);

    // 等 TUN 清理完，并收集致命的 TUN 错误。
    let tun_err = match tun_handle {
        Some(handle) => match handle.await {
            Ok(result) => result.err(),
            Err(e) => Some(anyhow::anyhow!("TUN 任务异常退出: {e}")),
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
                warn!("macOS 会话：恢复网络设置失败: {error:#}");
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

    rtt_task.0.abort();
    let _ = (&mut rtt_task.0).await;
    emit(stats.transport_summary());
    // 丢掉上游会中止它们的数据报任务，并关掉连接和端点。
    drop(primary);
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

async fn dial_session_upstreams(
    opts: &ClientOptions,
    shutdown_rx: &watch::Receiver<bool>,
    log_tx: &Option<mpsc::UnboundedSender<String>>,
    stats: &Arc<ClientStats>,
) -> Result<Option<(Upstream, Result<Option<Upstream>>)>> {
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

    dial_pair(
        connect_upstream(
            &opts.primary,
            &mut primary_rx,
            &primary_log,
            "主节点",
            stats,
        ),
        async move {
            match secondary_opts {
                Some(o) => {
                    connect_upstream(&o, &mut secondary_rx, &secondary_log, "国内节点", stats).await
                }
                None => Ok(None),
            }
        },
        Duration::from_millis(1500),
    )
    .await
}

async fn dial_pair<T>(
    primary: impl Future<Output = Result<Option<T>>>,
    secondary: impl Future<Output = Result<Option<T>>>,
    grace: Duration,
) -> Result<Option<(T, Result<Option<T>>)>> {
    tokio::pin!(primary, secondary);
    tokio::select! {
        result = &mut primary => {
            let Some(up) = result? else { return Ok(None) };
            let other = tokio::time::timeout(grace, secondary).await
                .unwrap_or_else(|_| Err(anyhow::anyhow!("国内节点未及时就绪，将在后台重连")));
            Ok(Some((up, other)))
        }
        other = &mut secondary => Ok(primary.await?.map(|up| (up, other))),
    }
}

async fn publish_ready(
    ready: Option<tokio::sync::oneshot::Receiver<()>>,
    stats: &ClientStats,
    shutdown: &watch::Receiver<bool>,
) -> bool {
    if let Some(rx) = ready
        && rx.await.is_err()
    {
        return false;
    }
    if *shutdown.borrow() {
        return false;
    }
    stats
        .connected_at_unix
        .store(protocol::unix_now_secs(), Ordering::Relaxed);
    stats.connected.store(true, Ordering::Release);
    true
}

struct SecondaryMonitor {
    opts: Option<UpstreamOptions>,
    mode: Arc<RouteModeCell>,
    tunnels: Arc<Tunnels>,
    domestic: Arc<DomesticEgressCell>,
    stats: Arc<ClientStats>,
    log: Option<mpsc::UnboundedSender<String>>,
}

impl SecondaryMonitor {
    fn emit(&self, msg: String) {
        info!("{msg}");
        if let Some(tx) = &self.log {
            let _ = tx.send(msg);
        }
    }

    async fn run(self, mut current: Option<Upstream>, mut shutdown: watch::Receiver<bool>) {
        let Some(opts) = &self.opts else { return };
        let mut delay = 1u64;
        loop {
            if *shutdown.borrow() {
                return;
            }
            if let Some(up) = current.take() {
                let started = tokio::time::Instant::now();
                let (tx, dead) = tokio::sync::oneshot::channel();
                let _guard = up.spawn_watchdog(move |_| {
                    let _ = tx.send(());
                });
                let handle = up.rtt_handle();
                let sample = async {
                    let mut tick = tokio::time::interval(Duration::from_secs(1));
                    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    let mut index = 0u64;
                    loop {
                        tick.tick().await;
                        index = index.wrapping_add(1);
                        if let Some(ms) = handle.sample_rtt_ms(index).await {
                            self.stats.secondary_rtt_ms.store(ms, Ordering::Relaxed);
                        }
                    }
                };
                tokio::select! {
                    _ = shutdown.wait_for(|v| *v) => return,
                    _ = dead => {},
                    _ = sample => {},
                }
                self.domestic.set(DomesticEgress::Direct);
                self.tunnels.replace_secondary(None);
                self.stats
                    .secondary_connected
                    .store(false, Ordering::Release);
                self.stats.secondary_rtt_ms.store(0, Ordering::Relaxed);
                self.emit("国内节点已断开，回退直连，后台重试".into());
                if started.elapsed() >= Duration::from_secs(30) {
                    delay = 1;
                }
            }
            tokio::select! {
                _ = shutdown.wait_for(|v| *v) => return,
                _ = tokio::time::sleep(Duration::from_secs(delay)) => {}
            }
            if self.mode.get() != crate::rules::RouteMode::Dual {
                delay = 1;
                continue;
            }
            delay = (delay * 2).min(30);
            self.stats.secondary_retries.fetch_add(1, Ordering::Relaxed);
            match connect_upstream(opts, &mut shutdown, &self.log, "国内节点", &self.stats).await
            {
                Ok(Some(up)) => {
                    self.tunnels.replace_secondary(Some(up.tunnel.clone()));
                    self.domestic.set(DomesticEgress::Secondary);
                    self.stats
                        .secondary_rtt_ms
                        .store(up.initial_rtt_ms, Ordering::Relaxed);
                    self.stats
                        .secondary_connected
                        .store(true, Ordering::Release);
                    self.emit("国内节点已恢复，新连接使用国内节点".into());
                    current = Some(up);
                }
                Ok(None) => return,
                Err(e) => {
                    self.emit(format!("国内节点重连失败，继续直连 ({e:#})"));
                    if !classify(&e).is_retryable() {
                        return;
                    }
                }
            }
        }
    }
}

fn resolve_domestic_egress(
    opts: &ClientOptions,
    secondary_res: Result<Option<Upstream>>,
    emit: &impl Fn(String),
) -> (Option<Upstream>, Arc<DomesticEgressCell>) {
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
    (secondary, DomesticEgressCell::new(domestic))
}

fn init_session_stats_and_logs(
    opts: &ClientOptions,
    stats: &ClientStats,
    primary: &Upstream,
    secondary: Option<&Upstream>,
    emit: &impl Fn(String),
) {
    let initial_rtt = primary.initial_rtt_ms;
    stats.rtt_ms.store(initial_rtt, Ordering::Relaxed);
    stats.jitter_tenths_ms.store(0, Ordering::Relaxed);
    stats.loss_bps.store(0, Ordering::Relaxed);
    stats.dup_active.store(false, Ordering::Relaxed);
    if let Some(sec) = secondary {
        stats
            .secondary_rtt_ms
            .store(sec.initial_rtt_ms, Ordering::Relaxed);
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
            "主节点双通道已连接并认证成功 [{}] ({}，UDP 通道初始 RTT {} ms)",
            opts.primary.protocol.label(),
            primary.server_addr,
            initial_rtt
        ));
    }
    if let Some(sec) = secondary {
        emit(format!(
            "国内节点已连接 ({}，RTT {} ms)，国内流量将走该隧道",
            sec.server_addr, sec.initial_rtt_ms
        ));
    }
}

fn spawn_rtt_sampler(
    primary: &Upstream,
    rtt_stats: Arc<ClientStats>,
    initial_rtt: u64,
    secondary_loop: impl Future<Output = ()> + Send + 'static,
) -> AbortOnDrop {
    let rtt_primary = primary.rtt_handle();
    let rtt_pacer = primary.tunnel.pacer().cloned();
    let duplication = primary.tunnel.game_dup_enabled();
    let primary_loop = async move {
        let mut jitter_est = JitterEstimator::default();
        let _ = jitter_est.observe_rtt_ms(initial_rtt);
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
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
                    .store(duplication && pacer.is_dup_active(), Ordering::Relaxed);
            } else {
                rtt_stats.loss_bps.store(0, Ordering::Relaxed);
                rtt_stats.dup_active.store(false, Ordering::Relaxed);
            }
        }
    };
    // 副节点拨号、心跳超时不能阻塞主节点探测。两条循环共用一个任务，退出时一起取消。
    spawn_link_monitors(primary_loop, secondary_loop)
}

fn spawn_link_monitors(
    primary_loop: impl std::future::Future<Output = ()> + Send + 'static,
    secondary_loop: impl std::future::Future<Output = ()> + Send + 'static,
) -> AbortOnDrop {
    AbortOnDrop(tokio::spawn(async move {
        tokio::pin!(primary_loop);
        tokio::select! {
            _ = &mut primary_loop => {}
            _ = secondary_loop => primary_loop.await,
        }
    }))
}

#[allow(clippy::too_many_arguments)]
fn spawn_tun_task(
    #[cfg(not(target_os = "macos"))] server_ips: Vec<std::net::IpAddr>,
    tun_tunnels: Arc<Tunnels>,
    tun_stats: Arc<ClientStats>,
    tun_router: Arc<Router>,
    tun_log_tx: Option<mpsc::UnboundedSender<String>>,
    tun_shutdown: watch::Receiver<bool>,
    tun_shutdown_tx: watch::Sender<bool>,
    #[cfg(target_os = "macos")] device: Option<crate::macos_network::TunDevice>,
    ready: tokio::sync::oneshot::Sender<()>,
) -> tokio::task::JoinHandle<Result<()>> {
    let tun_err_tx = tun_log_tx.clone();
    tokio::spawn(async move {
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
            ready,
        )
        .await;
        if let Err(e) = &res {
            warn!("TUN 模式异常: {e:#}");
            if let Some(tx) = &tun_err_tx {
                let _ = tx.send(format!("TUN 模式异常: {e:#}"));
            }
            // 拆掉整个会话，而不是留下半死的僵尸：界面还是绿的，TUN 流量却被黑洞了。
            let _ = tun_shutdown_tx.send(true);
        }
        res
    })
}

fn spawn_netwatch_guard(
    dest: SocketAddr,
    baseline: Option<std::net::IpAddr>,
    slot: Arc<std::sync::Mutex<Option<String>>>,
    tx: watch::Sender<bool>,
    log: Option<mpsc::UnboundedSender<String>>,
) -> AbortOnDrop {
    AbortOnDrop(tokio::spawn(async move {
        let change = netwatch::wait_for_change(dest, baseline).await;
        let msg = format!("{}，正在主动断开并立即重连", change.describe());
        warn!("{msg}");
        if let Some(tx) = &log {
            let _ = tx.send(msg.clone());
        }
        *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg);
        let _ = tx.send(true);
    }))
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
    if let Some(error) = tun_err
        .as_ref()
        .and_then(|e| e.downcast_ref::<ConnectError>())
        && error.is_network_cleanup()
    {
        return Err(error.clone().into());
    }
    if is_user_stop {
        return Ok(());
    }
    if let Some(detail) = net_change {
        return Err(ConnectError::NetworkChanged { detail }.into());
    }
    // 即使拆的时候 TUN 也报了任务退出错误，主隧道死亡仍是根因，
    // 所以 CLI 和 GUI 看到的始终是 `TunnelLost`（或 `NetworkChanged`）。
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

/// 为一个节点建立上游传输（`QUIC` 双车道，或 `AnyTLS` TCP 会话池）。
/// 握手期间被要求关闭时返回 `Ok(None)`（调用方应安静停掉）。
async fn connect_upstream(
    opts: &UpstreamOptions,
    shutdown_rx: &mut watch::Receiver<bool>,
    log_tx: &Option<mpsc::UnboundedSender<String>>,
    label: &str,
    stats: &Arc<ClientStats>,
) -> Result<Option<Upstream>> {
    let candidates = tokio::select! {
        _ = shutdown_rx.wait_for(|v| *v) => return Ok(None),
        res = resolve_server_addrs(&opts.server) => res?,
    };
    let msg = format!(
        "正在连接{label} [{}] {} -> {}",
        opts.protocol.label(),
        opts.server,
        format_candidates(&candidates)
    );
    info!("{msg}");
    if let Some(tx) = log_tx {
        let _ = tx.send(msg);
    }
    let configs = if opts.protocol.is_tcp() {
        None
    } else {
        Some((
            build_client_config(opts.insecure, false, opts.brutal_mbps)?,
            build_client_config(opts.insecure, true, 0)?,
        ))
    };
    let config_ref = configs.as_ref();
    let attempt = |addr| async move {
        tokio::time::timeout(
            Duration::from_secs(8),
            dial_address(opts, addr, config_ref, stats),
        )
        .await
        .with_context(|| format!("{} 握手或鉴权超时 ({addr})", opts.protocol.label()))?
        .with_context(|| format!("连接 {addr} 失败"))
    };
    // 单地址保留一次串行重试。多地址交错 IPv4/IPv6，首个完成全部认证的候选胜出。
    let connect = async {
        if let [addr] = candidates.as_slice() {
            match attempt(*addr).await {
                Err(e) if classify(&e).is_retryable() => attempt(*addr).await,
                result => result,
            }
        } else {
            race_candidates(&candidates, Duration::from_millis(250), attempt).await
        }
    };
    tokio::select! {
        biased;
        _ = shutdown_rx.wait_for(|v| *v) => Ok(None),
        result = connect => result.map(Some),
    }
}

// 竞速失败、超时或外部取消时，立即关闭两个端点和仍在握手的连接。
struct DialEndpoints(Endpoint, Endpoint);
impl Drop for DialEndpoints {
    fn drop(&mut self) {
        self.0.close(0u32.into(), b"dial_cancelled");
        self.1.close(0u32.into(), b"dial_cancelled");
    }
}

async fn dial_address(
    opts: &UpstreamOptions,
    server_addr: SocketAddr,
    configs: Option<&(quinn::ClientConfig, quinn::ClientConfig)>,
    stats: &Arc<ClientStats>,
) -> Result<Upstream> {
    let Some((tcp, udp)) = configs else {
        let (client, initial_rtt_ms) =
            AnyTlsClient::connect(server_addr, &opts.server_name, &opts.token, opts.insecure)
                .await?;
        let tunnel = TunnelSession::new_anytls(client.clone(), Arc::new(DashMap::new()));
        return Ok(Upstream {
            tunnel,
            server_addr,
            initial_rtt_ms,
            transport: UpstreamTransport::AnyTls { client },
        });
    };
    let (tcp_endpoint, udp_endpoint) = build_quic_endpoints(server_addr, tcp, udp)?;
    let endpoints = DialEndpoints(tcp_endpoint, udp_endpoint);
    let (tcp_authed, udp_authed) = tokio::try_join!(
        connect_and_auth(
            &endpoints.0,
            server_addr,
            &opts.server_name,
            &opts.token,
            opts.protocol
        ),
        connect_and_auth(
            &endpoints.1,
            server_addr,
            &opts.server_name,
            &opts.token,
            opts.protocol
        )
    )?;
    let tcp_conn = tcp_authed.conn.clone();
    let udp_conn = udp_authed.conn.clone();

    // 专用的 UDP 副本节拍器：只在 `udp_conn` 上采样丢包，不受 TCP 侧 BBR 丢包影响
    let pacer = UdpDupPacer::spawn(udp_conn.clone());

    // 专用 UDP 车道上的后台 QUIC 数据报接收，按 flow_id 分发
    let udp_dispatch: UdpDispatchMap = Arc::new(DashMap::new());
    let dgram_task = spawn_quic_datagram_dispatcher(
        udp_conn.clone(),
        udp_dispatch.clone(),
        opts.protocol,
        stats.clone(),
    );

    let initial_rtt_ms = udp_conn.rtt().as_millis() as u64;
    let tunnel = TunnelSession::new_quic(
        tcp_conn.clone(),
        udp_conn.clone(),
        pacer,
        udp_dispatch,
        opts.protocol,
        opts.game_dup,
    );

    Ok(Upstream {
        tunnel,
        server_addr,
        initial_rtt_ms,
        transport: UpstreamTransport::Quic(Box::new(QuicUpstream {
            tcp_conn,
            udp_conn,
            _endpoints: endpoints,
            _tcp_authed: tcp_authed,
            _udp_authed: udp_authed,
            _dgram_task: dgram_task,
        })),
    })
}

fn build_quic_endpoints(
    server: SocketAddr,
    tcp_config: &quinn::ClientConfig,
    udp_config: &quinn::ClientConfig,
) -> Result<(Endpoint, Endpoint)> {
    let bind_addr = unspecified_bind_for(server);
    let tcp_sock = bind_tuned_udp_socket(bind_addr, 8 * 1024 * 1024)?;
    crate::direct::pin_udp_socket_to_active_physical_if(&tcp_sock, server);
    let mut tcp_ep = Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        tcp_sock,
        Arc::new(quinn::TokioRuntime),
    )?;
    tcp_ep.set_default_client_config(tcp_config.clone());
    let udp_sock = bind_tuned_udp_socket(bind_addr, 2 * 1024 * 1024)?;
    crate::direct::pin_udp_socket_to_active_physical_if(&udp_sock, server);
    let mut udp_ep = Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        udp_sock,
        Arc::new(quinn::TokioRuntime),
    )?;
    udp_ep.set_default_client_config(udp_config.clone());
    Ok((tcp_ep, udp_ep))
}

fn spawn_quic_datagram_dispatcher(
    dgram_conn: quinn::Connection,
    dispatch: UdpDispatchMap,
    dgram_proto: NodeProtocol,
    stats: Arc<ClientStats>,
) -> AbortOnDrop {
    AbortOnDrop(tokio::spawn(async move {
        let mut hy2_reasm = Hy2UdpReassembler::default();
        while let Ok(raw) = dgram_conn.read_datagram().await {
            match dgram_proto {
                NodeProtocol::Gacl => match UdpFrame::decode(raw) {
                    Ok(frame) => {
                        if let Some(tx) = dispatch.get(&frame.flow_id) {
                            stats.dispatch_udp(&tx, frame);
                        }
                    }
                    Err(e) => warn!("invalid udp frame from server: {:#}", e),
                },
                NodeProtocol::Hysteria2 => match hy2_reasm.decode(raw) {
                    Ok(Some((sid, pid, addr_str, payload))) => {
                        if let Ok(flow_id) = u16::try_from(sid) {
                            match parse_hy2_addr(&addr_str) {
                                Ok(addr) => {
                                    if let Some(tx) = dispatch.get(&flow_id) {
                                        stats.dispatch_udp(
                                            &tx,
                                            UdpFrame {
                                                flow_id,
                                                seq: pid,
                                                flags: 0,
                                                addr,
                                                payload,
                                            },
                                        );
                                    }
                                }
                                Err(e) => warn!("invalid hy2 udp addr from server: {:#}", e),
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(e) => warn!("invalid hy2 udp datagram from server: {:#}", e),
                },
                NodeProtocol::AnyTls => {}
            }
        }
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
            // 1. 打开 HTTP/3 客户端控制流（空的 SETTINGS），并一直开着。
            let mut ctrl_send = conn.open_uni().await.context("打开 HTTP/3 控制流失败")?;
            ctrl_send
                .write_all(&encode_h3_control_stream())
                .await
                .context("发送 HTTP/3 SETTINGS 失败")?;

            // 排空服务端的单向 HTTP/3 控制流和 QPACK 流。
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

            // 2. 发送带 `hysteria-auth` 头的 HTTP/3 POST /auth。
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

/// 用真实握手加令牌认证探测一个节点（4 秒超时），
/// 并返回测到的 RTT，单位毫秒。支持 `GACL`、`Hysteria2` 和 `AnyTLS`。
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

    // 候选列表和真正连接时一样：即使 DNS 很慢、前 3 个 IP 被黑洞，
    // `race_candidates_within` 也会把尝试排进 `remaining`，第 4 个 IP 仍然会跑。
    race_candidates_within(&candidates, remaining, |server_addr| {
        let client_config = client_config.clone();
        async move {
            let sock = std::net::UdpSocket::bind(unspecified_bind_for(server_addr))?;
            crate::direct::pin_udp_socket_to_active_physical_if(&sock, server_addr);
            let mut endpoint = Endpoint::new(
                quinn::EndpointConfig::default(),
                None,
                sock,
                Arc::new(quinn::TokioRuntime),
            )?;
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
