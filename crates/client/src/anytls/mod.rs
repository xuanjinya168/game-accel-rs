//! 原生 AnyTLS v2 客户端传输：TLS 会话池、动态填充整形、
//! 复用的逻辑流（`cmdSYN` / `cmdSYNACK` / `cmdPSH` / `cmdFIN`）、心跳 RTT 监测，
//! 以及按流的 sing-box UDP-over-TCP v2（UoT v2）UDP 隧道。

mod session;
mod stream;

pub use stream::{AnyTlsRecvHalf, AnyTlsSendHalf};

use self::session::{AllSessions, AnyTlsSession, IdlePool, SessionCloseGuard};
use crate::AbortOnDrop;
use crate::quic::{
    PROBE_TOTAL_TIMEOUT, build_rustls_client_config, race_candidates_within, resolve_server_addrs,
};
use crate::relay::UdpDispatchMap;
use anyhow::{Context, Result, bail};
use bytes::Bytes;
use dashmap::DashMap;
use protocol::anytls::{
    PaddingFactory, UOT_V2_MAGIC_HOST, UotRequest, encode_uot_packet, read_uot_packet,
};
use protocol::frame::{TargetAddr, UdpFrame};
use rustls::pki_types::ServerName;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, watch};
use tracing::{debug, info, warn};

const IDLE_CHECK_INTERVAL: Duration = Duration::from_secs(30);
const IDLE_SESSION_TIMEOUT: Duration = Duration::from_secs(60);
const MIN_IDLE_SESSION: usize = 2;
const PREWARM_IDLE_SESSIONS: usize = 2;
const MAX_IDLE_SESSIONS: usize = 16;
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(5);
/// 控制连接在单次心跳超时后允许容忍的连续超时次数；达到上限后再尝试静默重建控制连接，
/// 避免跨国链路偶发几秒丢包就立刻拆掉整个隧道和 TUN 路由。
const HEARTBEAT_MAX_CONSECUTIVE_TIMEOUTS: u32 = 2;
/// 控制连接失联后静默重建的总超时预算。
const CONTROL_RECOVERY_TIMEOUT: Duration = Duration::from_secs(8);
const UOT_FLOW_SAFETY_IDLE_TIMEOUT: Duration = Duration::from_secs(200);

/// 单个节点的池化 AnyTLS v2 客户端传输（TCP 流加 UoT v2 的 UDP 流）。
pub(crate) struct AnyTlsClient {
    server_addr: SocketAddr,
    server_name: ServerName<'static>,
    token: String,
    tls_config: Arc<rustls::ClientConfig>,
    padding: Arc<RwLock<PaddingFactory>>,
    session_counter: AtomicU64,
    idle_pool: IdlePool,
    all_sessions: AllSessions,
    control_session: Mutex<Arc<AnyTlsSession>>,
    /// 共享的复用 TLS 会话，承载全部 UoT v2 的 UDP/DNS 逻辑流
    /// （每条流一个 `stream_id`），避免每次 DNS 都做 TCP 加 TLS 握手，也避免连接突发。
    uot_session: Mutex<Option<Arc<AnyTlsSession>>>,
    uot_dial_lock: tokio::sync::Mutex<()>,
    rtt_ms: AtomicU64,
    heartbeat_timeout_ms: AtomicU64,
    consecutive_heartbeat_timeouts: AtomicU32,
    closed: AtomicBool,
    closed_tx: watch::Sender<bool>,
    closed_rx: watch::Receiver<bool>,
    close_reason: Mutex<Option<String>>,
    udp_flow_gen: AtomicU64,
    udp_flows: DashMap<u16, (u64, mpsc::Sender<(TargetAddr, Bytes)>)>,
    _cleanup_task: AbortOnDrop,
}

impl AnyTlsClient {
    /// 拨初始的控制 TLS 会话，认证，确认 AnyTLS v2 握手，
    /// 测量初始 RTT，并启动空闲会话池的回收器。
    pub(crate) async fn connect(
        server_addr: SocketAddr,
        server_name_raw: &str,
        token: &str,
        insecure: bool,
    ) -> Result<(Arc<Self>, u64)> {
        let server_name = parse_server_name(server_name_raw, server_addr)?;
        let tls_config = Arc::new(build_rustls_client_config(insecure, None));
        let padding = Arc::new(RwLock::new(PaddingFactory::default_scheme()));
        let idle_pool: IdlePool = Arc::new(Mutex::new(BTreeMap::new()));
        let all_sessions: AllSessions = Arc::new(Mutex::new(HashMap::new()));

        let control = AnyTlsSession::dial(
            1,
            server_addr,
            server_name.clone(),
            token,
            tls_config.clone(),
            padding.clone(),
            false,
            None,
            Some(all_sessions.clone()),
        )
        .await?;
        // `connect()` 本身跑在调用方的握手超时之下：验证期间被取消时，
        // 控制会话不能连同后台任务一起留下来。
        let control_guard = SessionCloseGuard::new(control);
        all_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(1, Arc::downgrade(control_guard.session()));

        let initial_rtt = control_guard
            .session()
            .verify_v2_and_measure_rtt(HEARTBEAT_TIMEOUT)
            .await?;
        let control = control_guard.disarm();

        let pool_for_reaper = idle_pool.clone();
        let cleanup_task = AbortOnDrop(tokio::spawn(async move {
            let mut tick = tokio::time::interval(IDLE_CHECK_INTERVAL);
            loop {
                tick.tick().await;
                let cutoff = Instant::now() - IDLE_SESSION_TIMEOUT;
                let to_close: Vec<Arc<AnyTlsSession>> = {
                    let mut guard = pool_for_reaper.lock().unwrap_or_else(|e| e.into_inner());
                    let mut keep = 0usize;
                    let mut evict_keys = Vec::new();
                    let mut evict_sessions = Vec::new();
                    // 从新到旧遍历，让最新的 `MIN_IDLE_SESSION` 条保持温热。
                    for (&seq, (idle_since, sess)) in guard.iter().rev() {
                        if sess.is_closed() {
                            evict_keys.push(seq);
                            continue;
                        }
                        if *idle_since >= cutoff || keep < MIN_IDLE_SESSION {
                            keep += 1;
                        } else {
                            evict_keys.push(seq);
                            evict_sessions.push(sess.clone());
                        }
                    }
                    for k in evict_keys {
                        guard.remove(&k);
                    }
                    evict_sessions
                };
                for sess in to_close {
                    sess.close();
                }
            }
        }));

        let (closed_tx, closed_rx) = watch::channel(false);
        let client = Arc::new(Self {
            server_addr,
            server_name,
            token: token.to_string(),
            tls_config,
            padding,
            session_counter: AtomicU64::new(1),
            idle_pool,
            all_sessions,
            control_session: Mutex::new(control),
            uot_session: Mutex::new(None),
            uot_dial_lock: tokio::sync::Mutex::new(()),
            rtt_ms: AtomicU64::new(initial_rtt),
            heartbeat_timeout_ms: AtomicU64::new(HEARTBEAT_TIMEOUT.as_millis() as u64),
            consecutive_heartbeat_timeouts: AtomicU32::new(0),
            closed: AtomicBool::new(false),
            closed_tx,
            closed_rx,
            close_reason: Mutex::new(None),
            udp_flow_gen: AtomicU64::new(1),
            udp_flows: DashMap::new(),
            _cleanup_task: cleanup_task,
        });

        // 异步预热空闲的池化 TLS 会话，这样最初的并发页面加载
        // 可以跳过冷的 TCP 加 TLS 1.3 握手，又不拖慢 `connect()`。
        client.spawn_prewarm(PREWARM_IDLE_SESSIONS);

        Ok((client, initial_rtt))
    }

    fn spawn_prewarm(self: &Arc<Self>, count: usize) {
        for _ in 0..count {
            let weak = Arc::downgrade(self);
            tokio::spawn(async move {
                let Some(client) = weak.upgrade() else {
                    return;
                };
                if client.is_closed() {
                    return;
                }
                let already_warm = client
                    .idle_pool
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .len();
                if already_warm >= count {
                    return;
                }
                match client.dial_pooled_session().await {
                    Ok(sess) => client.push_idle_session(sess),
                    Err(e) => debug!("anytls pool prewarm dial skipped: {e:#}"),
                }
            });
        }
    }

    fn push_idle_session(&self, sess: Arc<AnyTlsSession>) {
        if self.is_closed() || sess.is_closed() {
            sess.close();
            return;
        }
        let evicted = {
            let mut pool = self.idle_pool.lock().unwrap_or_else(|e| e.into_inner());
            if self.is_closed() || sess.is_closed() {
                drop(pool);
                sess.close();
                return;
            }
            pool.insert(sess.seq, (Instant::now(), sess));
            let mut extra = Vec::new();
            while pool.len() > MAX_IDLE_SESSIONS {
                if let Some((_, (_, oldest))) = pool.pop_first() {
                    extra.push(oldest);
                }
            }
            extra
        };
        for old in evicted {
            old.close();
        }
    }

    fn current_control_session(&self) -> Arc<AnyTlsSession> {
        self.control_session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(crate) fn closed_rx(&self) -> watch::Receiver<bool> {
        self.closed_rx.clone()
    }

    pub(crate) fn close_reason(&self) -> Option<String> {
        self.close_reason
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 底层控制连接已经关闭但客户端仍活着时返回 `true`，让遥测循环尽快在 1 秒内触发静默重建或上报断线。
    pub(crate) fn needs_control_recovery(&self) -> bool {
        !self.is_closed() && self.current_control_session().is_closed()
    }

    pub(crate) fn rtt_ms(&self) -> u64 {
        self.rtt_ms.load(Ordering::Relaxed)
    }

    fn heartbeat_timeout(&self) -> Duration {
        Duration::from_millis(self.heartbeat_timeout_ms.load(Ordering::Relaxed))
    }

    #[cfg(test)]
    pub(super) fn set_heartbeat_timeout(&self, timeout: Duration) {
        self.heartbeat_timeout_ms
            .store(timeout.as_millis().max(1) as u64, Ordering::Relaxed);
    }

    fn fail_with_reason(&self, reason: String) {
        self.close_reason
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_or_insert(reason);
        self.close_all();
    }

    async fn recover_control_session(&self, trigger_reason: &str) -> Option<u64> {
        if self.is_closed() {
            return None;
        }
        let timeout = self.heartbeat_timeout();
        let recovery_budget = CONTROL_RECOVERY_TIMEOUT.max(timeout);
        let seq = self.session_counter.fetch_add(1, Ordering::Relaxed) + 1;
        let mut closed_rx = self.closed_rx.clone();

        let dial_and_verify = async {
            let fresh = AnyTlsSession::dial(
                seq,
                self.server_addr,
                self.server_name.clone(),
                &self.token,
                self.tls_config.clone(),
                self.padding.clone(),
                false,
                None,
                Some(self.all_sessions.clone()),
            )
            .await?;
            let guard = SessionCloseGuard::new(fresh);
            self.all_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(seq, Arc::downgrade(guard.session()));
            let rtt = guard.session().verify_v2_and_measure_rtt(timeout).await?;
            Ok::<(Arc<AnyTlsSession>, u64), anyhow::Error>((guard.disarm(), rtt))
        };

        let outcome = tokio::select! {
            biased;
            _ = closed_rx.wait_for(|closed| *closed) => return None,
            res = tokio::time::timeout(recovery_budget, dial_and_verify) => res,
        };

        if self.is_closed() {
            if let Ok(Ok((fresh, _))) = outcome {
                fresh.close();
            }
            return None;
        }

        match outcome {
            Ok(Ok((fresh, rtt))) => {
                let old = {
                    let mut slot = self
                        .control_session
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if self.is_closed() {
                        drop(slot);
                        fresh.close();
                        return None;
                    }
                    std::mem::replace(&mut *slot, fresh)
                };
                old.close();
                self.consecutive_heartbeat_timeouts
                    .store(0, Ordering::Release);
                self.rtt_ms.store(rtt, Ordering::Relaxed);
                info!(
                    trigger = trigger_reason,
                    rtt_ms = rtt,
                    "AnyTLS 控制连接已静默重建，保持当前隧道与 TUN 不断开"
                );
                Some(rtt)
            }
            Ok(Err(err)) => {
                let detail = if !crate::classify(&err).is_retryable() {
                    format!("{err:#}")
                } else {
                    format!("{trigger_reason}，重建控制连接失败: {err:#}")
                };
                warn!("AnyTLS 控制连接恢复失败，断开主隧道: {detail}");
                self.fail_with_reason(detail);
                None
            }
            Err(_) => {
                let detail = format!("{trigger_reason}，重建控制连接超时");
                warn!("AnyTLS 控制连接恢复超时，断开主隧道: {detail}");
                self.fail_with_reason(detail);
                None
            }
        }
    }

    /// 探测持久的控制会话，刷新实时 RTT，并区分偶发抖动与真正的死路径：
    /// - 底层连接仍活着时，单次心跳超时只记日志并容忍到上限，避免跨国链路短时抖动就拆掉整个 TUN；
    /// - 连续超时达到上限或控制连接本身断开时，先静默重建控制连接（服务端明确拒绝除外），
    ///   只有重建也失败才关闭整个客户端并上报具体原因。
    pub(crate) async fn refresh_rtt(&self) -> Option<u64> {
        if self.is_closed() {
            return None;
        }
        let control = self.current_control_session();
        if control.is_closed() {
            if let Some(rejected) = control.auth_rejection() {
                warn!("AnyTLS 控制连接被服务端拒绝: {rejected}");
                self.fail_with_reason(rejected);
                return None;
            }
            let reason = control
                .disconnect_reason()
                .unwrap_or_else(|| "AnyTLS 控制连接已关闭".to_string());
            warn!("AnyTLS 控制连接已断开，尝试静默重建: {reason}");
            return self.recover_control_session(&reason).await;
        }

        let timeout = self.heartbeat_timeout();
        match control.ping_rtt(timeout).await {
            Ok(rtt) => {
                let prev_failures = self
                    .consecutive_heartbeat_timeouts
                    .swap(0, Ordering::AcqRel);
                if prev_failures > 0 {
                    info!(prev_failures, rtt_ms = rtt, "AnyTLS 控制连接心跳已恢复");
                }
                self.rtt_ms.store(rtt, Ordering::Relaxed);
                Some(rtt)
            }
            Err(e) => {
                if self.is_closed() {
                    return None;
                }
                if !control.is_closed() {
                    let failures = self
                        .consecutive_heartbeat_timeouts
                        .fetch_add(1, Ordering::AcqRel)
                        + 1;
                    if failures < HEARTBEAT_MAX_CONSECUTIVE_TIMEOUTS {
                        warn!(
                            failures,
                            limit = HEARTBEAT_MAX_CONSECUTIVE_TIMEOUTS,
                            timeout_ms = timeout.as_millis() as u64,
                            error = %format!("{e:#}"),
                            "AnyTLS 控制连接心跳超时，暂不断开隧道，等待下次探测"
                        );
                        return None;
                    }
                    warn!(
                        failures,
                        timeout_ms = timeout.as_millis() as u64,
                        error = %format!("{e:#}"),
                        "AnyTLS 控制连接连续心跳超时，关闭旧控制连接并尝试静默重建"
                    );
                    control.close();
                    let reason = format!("心跳连续 {failures} 次超时");
                    return self.recover_control_session(&reason).await;
                }

                if let Some(rejected) = control.auth_rejection() {
                    warn!("AnyTLS 控制连接在心跳期间被服务端拒绝: {rejected}");
                    self.fail_with_reason(rejected);
                    return None;
                }
                let reason = control
                    .disconnect_reason()
                    .unwrap_or_else(|| format!("{e:#}"));
                warn!("AnyTLS 控制连接在心跳期间断开，尝试静默重建: {reason}");
                self.recover_control_session(&reason).await
            }
        }
    }

    pub(crate) fn close_all(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let _ = self.closed_tx.send(true);
        self.udp_flows.clear();
        if let Some(uot) = self
            .uot_session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            uot.close();
        }
        self.current_control_session().close();
        let sessions: Vec<Arc<AnyTlsSession>> = {
            let mut all = self.all_sessions.lock().unwrap_or_else(|e| e.into_inner());
            let list = all.values().filter_map(Weak::upgrade).collect();
            all.clear();
            list
        };
        self.idle_pool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        for s in sessions {
            s.close();
        }
    }

    fn pop_idle_session(&self) -> Option<Arc<AnyTlsSession>> {
        let mut pool = self.idle_pool.lock().unwrap();
        while let Some((_, (_, sess))) = pool.pop_last() {
            if !sess.is_closed() {
                return Some(sess);
            }
        }
        None
    }

    async fn dial_pooled_session(&self) -> Result<Arc<AnyTlsSession>> {
        let seq = self.session_counter.fetch_add(1, Ordering::Relaxed) + 1;
        let sess = AnyTlsSession::dial(
            seq,
            self.server_addr,
            self.server_name.clone(),
            &self.token,
            self.tls_config.clone(),
            self.padding.clone(),
            true,
            Some(self.idle_pool.clone()),
            Some(self.all_sessions.clone()),
        )
        .await?;
        self.all_sessions
            .lock()
            .unwrap()
            .insert(seq, Arc::downgrade(&sess));
        Ok(sess)
    }

    /// 用 AnyTLS 会话池打开一条被代理的 TCP（或 UoT）逻辑流
    /// （有空闲时复用最新的空闲 TLS 会话，并透明地重拨一次）。
    pub(crate) async fn open_stream(
        &self,
        target: &TargetAddr,
    ) -> Result<(AnyTlsSendHalf, AnyTlsRecvHalf)> {
        if self.is_closed() {
            bail!("AnyTLS 客户端已关闭");
        }
        if let Some(reused) = self.pop_idle_session() {
            match reused.open_stream(target, true).await {
                Ok(pair) => return Ok(pair),
                Err(_) => reused.close(),
            }
        }
        let fresh = SessionCloseGuard::new(self.dial_pooled_session().await?);
        let pair = fresh.session().open_stream(target, true).await?;
        // 流的两半现在拥有这个会话（用完再还回池里）。
        fresh.disarm();
        Ok(pair)
    }

    /// 在共享的 UoT TLS 会话上打开一条复用的 UoT v2 逻辑流（1 个 RTT，
    /// 每次查询零 TCP 加 TLS 握手开销；关掉了会透明地自动重拨）。
    async fn open_uot_stream(
        &self,
        target: &TargetAddr,
    ) -> Result<(AnyTlsSendHalf, AnyTlsRecvHalf)> {
        if self.is_closed() {
            bail!("AnyTLS 客户端已关闭");
        }
        let existing = {
            let guard = self.uot_session.lock().unwrap();
            guard.as_ref().filter(|s| !s.is_closed()).cloned()
        };
        if let Some(sess) = existing {
            match sess.open_stream(target, false).await {
                Ok(pair) => return Ok(pair),
                Err(_) => sess.close(),
            }
        }

        let _dial_guard = self.uot_dial_lock.lock().await;
        if self.is_closed() {
            bail!("AnyTLS 客户端已关闭");
        }
        let recheck = {
            let guard = self.uot_session.lock().unwrap();
            guard.as_ref().filter(|s| !s.is_closed()).cloned()
        };
        let sess = if let Some(s) = recheck {
            s
        } else {
            let seq = self.session_counter.fetch_add(1, Ordering::Relaxed) + 1;
            let fresh = AnyTlsSession::dial(
                seq,
                self.server_addr,
                self.server_name.clone(),
                &self.token,
                self.tls_config.clone(),
                self.padding.clone(),
                false,
                None,
                Some(self.all_sessions.clone()),
            )
            .await?;
            // 每条 UDP/DNS 流共用：单独一条慢流绝不能冻住其他流。
            fresh.set_evict_slow_streams(true);
            self.all_sessions
                .lock()
                .unwrap()
                .insert(seq, Arc::downgrade(&fresh));
            *self.uot_session.lock().unwrap() = Some(fresh.clone());
            fresh
        };
        sess.open_stream(target, false).await
    }

    /// 在 sing-box UoT v2 上做非阻塞 UDP 发送（每个 `flow_id` 一条专用的全锥 UoT 流）。
    pub(crate) fn send_udp(
        self: &Arc<Self>,
        flow_id: u16,
        dst: TargetAddr,
        payload: Bytes,
        udp_dispatch: &UdpDispatchMap,
    ) -> bool {
        if self.is_closed() {
            return false;
        }
        if let Some(entry) = self.udp_flows.get(&flow_id).map(|e| (e.0, e.1.clone())) {
            match entry.1.try_send((dst.clone(), payload.clone())) {
                Ok(()) | Err(TrySendError::Full(_)) => return true,
                Err(TrySendError::Closed(_)) => {
                    self.udp_flows
                        .remove_if(&flow_id, |_, (gen_id, _)| *gen_id == entry.0);
                }
            }
        }

        let flow_gen = self.udp_flow_gen.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel::<(TargetAddr, Bytes)>(256);
        let _ = tx.try_send((dst, payload));
        // 重要：唯一的 `mpsc::Sender` 留在 `self.udp_flows` 里（绝不把克隆传进 `run_uot_flow`），
        // 这样 `release_udp_flow` 会立刻关掉 `rx`。
        self.udp_flows.insert(flow_id, (flow_gen, tx));

        let client = self.clone();
        let dispatch = udp_dispatch.clone();
        tokio::spawn(async move {
            run_uot_flow(client, flow_id, flow_gen, rx, dispatch).await;
        });
        true
    }

    pub(crate) fn release_udp_flow(&self, flow_id: u16) {
        self.udp_flows.remove(&flow_id);
    }
}

async fn run_uot_flow(
    client: Arc<AnyTlsClient>,
    flow_id: u16,
    flow_gen: u64,
    mut rx: mpsc::Receiver<(TargetAddr, Bytes)>,
    dispatch: UdpDispatchMap,
) {
    let magic = TargetAddr::Domain(UOT_V2_MAGIC_HOST.to_string(), 0);
    let Ok((mut send, mut recv)) = client.open_uot_stream(&magic).await else {
        remove_udp_flow_if_same(&client, flow_id, flow_gen);
        return;
    };

    let zero_addr = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
    let req = UotRequest {
        is_connect: false,
        destination: zero_addr.clone(),
    };
    if req.write_to(&mut send).await.is_err() {
        remove_udp_flow_if_same(&client, flow_id, flow_gen);
        return;
    }

    let mut rx_task = tokio::spawn(async move {
        while let Ok((addr, payload)) = read_uot_packet(&mut recv, false, &zero_addr).await {
            if let Some(flow_tx) = dispatch.get(&flow_id) {
                let _ = flow_tx.try_send(UdpFrame {
                    flow_id,
                    seq: 0,
                    flags: 0,
                    addr,
                    payload,
                });
            } else {
                break;
            }
        }
    });

    loop {
        tokio::select! {
            biased;
            _ = &mut rx_task => break,
            pkt_res = tokio::time::timeout(UOT_FLOW_SAFETY_IDLE_TIMEOUT, rx.recv()) => {
                match pkt_res {
                    Ok(Some((dst, payload))) => {
                        let Ok(pkt) = encode_uot_packet(false, &dst, &payload) else {
                            continue;
                        };
                        if send.write_all(&pkt).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }
        }
    }
    send.finish();
    rx_task.abort();
    remove_udp_flow_if_same(&client, flow_id, flow_gen);
}

fn remove_udp_flow_if_same(client: &AnyTlsClient, flow_id: u16, flow_gen: u64) {
    client
        .udp_flows
        .remove_if(&flow_id, |_, (cur_gen, _)| *cur_gen == flow_gen);
}

pub(crate) fn parse_server_name(
    raw: &str,
    fallback_addr: SocketAddr,
) -> Result<ServerName<'static>> {
    let s = raw.trim().trim_matches(['[', ']']);
    if !s.is_empty()
        && let Ok(name) = ServerName::try_from(s.to_string())
    {
        return Ok(name);
    }
    Ok(ServerName::from(fallback_addr.ip()))
}

/// 用真实的 TCP、TLS、认证和 v2 心跳往返探测一个 AnyTLS 节点（4 秒超时）。
pub(crate) async fn probe_anytls_rtt(
    server: &str,
    server_name: &str,
    token: &str,
    insecure: bool,
) -> Result<u64> {
    let deadline = tokio::time::Instant::now() + PROBE_TOTAL_TIMEOUT;
    let candidates = tokio::time::timeout_at(deadline, resolve_server_addrs(server))
        .await
        .context("测速超时 (>4s)")??;
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());

    // 竞速和真正连接相同的候选列表，按 DNS 之后剩下的 `remaining` 预算分配错开间隔，
    // 这样即使前面的候选挂着，4 个候选都有机会。
    race_candidates_within(&candidates, remaining, |server_addr| async move {
        let sni = parse_server_name(server_name, server_addr)?;
        let tls_config = Arc::new(build_rustls_client_config(insecure, None));
        let padding = Arc::new(RwLock::new(PaddingFactory::default_scheme()));
        let sess = AnyTlsSession::dial(
            1,
            server_addr,
            sni,
            token,
            tls_config,
            padding,
            false,
            None,
            None,
        )
        .await?;
        // 取消时也要关掉（竞速输掉的候选，或 4 秒探测超时）：后台任务各自持有 `Arc`，
        // 跳过 `close()` 会泄漏套接字。
        let guard = SessionCloseGuard::new(sess);
        guard
            .session()
            .verify_v2_and_measure_rtt(Duration::from_secs(3))
            .await
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::session::WriteCmd;
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::AsyncReadExt;
    use tokio::sync::oneshot;
    use tokio_rustls::TlsAcceptor;

    /// 即使写队列已满（`WriteCmd::Close` 入不了队）、写端又堵在一个不再读的对端上，
    /// `close()` 也必须结束写任务并释放操作系统套接字。
    #[tokio::test]
    async fn close_releases_socket_even_when_write_queue_is_full() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
        let srv_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (resume_tx, resume_rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            // 一直不读，直到被叫停，这样客户端的套接字缓冲和队列会填满。
            let _ = resume_rx.await;
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match tls.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
            }
        });

        let sess = AnyTlsSession::dial(
            1,
            addr,
            ServerName::try_from("localhost").unwrap(),
            "pw",
            Arc::new(build_rustls_client_config(true, None)),
            Arc::new(RwLock::new(PaddingFactory::default_scheme())),
            false,
            None,
            None,
        )
        .await
        .unwrap();

        // 先把内核套接字缓冲填到写端堵住，再把 256 槽的队列填满。
        let chunk = Bytes::from(vec![0x5au8; 60 * 1024]);
        let fill_queue = || {
            for _ in 0..20_000 {
                match sess.write_tx.try_send(WriteCmd::Data {
                    stream_id: 1,
                    data: chunk.clone(),
                }) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => return true,
                    Err(TrySendError::Closed(_)) => panic!("writer closed early"),
                }
            }
            false
        };
        let mut full = false;
        for _ in 0..200 {
            if fill_queue() {
                tokio::time::sleep(Duration::from_millis(50)).await;
                if fill_queue() {
                    full = true;
                    break;
                }
            }
            tokio::task::yield_now().await;
        }
        assert!(full, "write queue never filled up");
        assert!(sess.write_tx.capacity() == 0, "writer is not blocked");

        sess.close();
        // 让对端再读：它会排掉已经在途的数据，然后必须看到 EOF。
        // 修复之前，写端会一直排队列，然后永远等下去。
        let _ = resume_tx.send(());
        tokio::time::timeout(Duration::from_secs(5), srv)
            .await
            .expect("socket was not released after close() with a full write queue")
            .unwrap();
    }

    fn test_tls_acceptor() -> TlsAcceptor {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
        let srv_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        TlsAcceptor::from(Arc::new(srv_cfg))
    }

    /// 等心跳时探测被取消（竞速输掉的候选，或整体探测超时）仍然必须关掉 TLS 会话，
    /// 而不是泄漏套接字。
    #[tokio::test]
    async fn cancelled_probe_session_is_closed_by_guard() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let acceptor = test_tls_acceptor();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            // 永远不应答心跳，只等客户端离开。
            let mut buf = vec![0u8; 4096];
            loop {
                match tls.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
            }
        });

        let sess = AnyTlsSession::dial(
            1,
            addr,
            ServerName::try_from("localhost").unwrap(),
            "pw",
            Arc::new(build_rustls_client_config(true, None)),
            Arc::new(RwLock::new(PaddingFactory::default_scheme())),
            false,
            None,
            None,
        )
        .await
        .unwrap();
        let probe = async move {
            let guard = SessionCloseGuard::new(sess);
            guard
                .session()
                .verify_v2_and_measure_rtt(Duration::from_secs(3))
                .await
        };
        // 在心跳中途取消，和 `race_candidates` 里输掉的候选一样。
        assert!(
            tokio::time::timeout(Duration::from_millis(200), probe)
                .await
                .is_err()
        );
        tokio::time::timeout(Duration::from_secs(2), srv)
            .await
            .expect("cancelled probe left the TLS session open")
            .unwrap();
    }

    /// 在共享（UoT）会话上，一条消费者永远不读的流不得挡住其他流的投递：
    /// 有界等待之后它会被踢掉，快流继续收，并且只告诉服务端关掉这条慢流。
    #[tokio::test]
    async fn slow_stream_does_not_block_other_streams_on_shared_session() {
        use protocol::anytls::{CMD_FIN, CMD_PSH, CMD_SYN, encode_frame, read_frame};

        let _ = rustls::crypto::ring::default_provider().install_default();
        let acceptor = test_tls_acceptor();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (fin_tx, fin_rx) = oneshot::channel::<u32>();

        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            let (mut rd, mut wr) = tokio::io::split(tls);
            // 认证头：32 字节 sha256，加 u16 的填充长度，再加填充。
            let mut hdr = [0u8; 34];
            rd.read_exact(&mut hdr).await.unwrap();
            let pad = u16::from_be_bytes([hdr[32], hdr[33]]) as usize;
            let mut skip = vec![0u8; pad];
            rd.read_exact(&mut skip).await.unwrap();

            let mut synced = Vec::new();
            while synced.len() < 2 {
                let (h, _) = read_frame(&mut rd).await.unwrap();
                if h.cmd == CMD_SYN {
                    synced.push(h.stream_id);
                }
            }
            let (slow, fast) = (synced[0], synced[1]);
            // 往慢流里灌远超 128 槽队列的数据，然后再和快流说话。
            let chunk = vec![0xAAu8; 512];
            for _ in 0..400 {
                wr.write_all(&encode_frame(CMD_PSH, slow, &chunk).unwrap())
                    .await
                    .unwrap();
            }
            wr.write_all(&encode_frame(CMD_PSH, fast, b"fast-ok").unwrap())
                .await
                .unwrap();
            wr.flush().await.unwrap();

            let mut fin_tx = Some(fin_tx);
            while let Ok((h, _)) = read_frame(&mut rd).await {
                if h.cmd == CMD_FIN
                    && let Some(tx) = fin_tx.take()
                {
                    let _ = tx.send(h.stream_id);
                }
            }
            slow
        });

        let sess = AnyTlsSession::dial(
            7,
            addr,
            ServerName::try_from("localhost").unwrap(),
            "pw",
            Arc::new(build_rustls_client_config(true, None)),
            Arc::new(RwLock::new(PaddingFactory::default_scheme())),
            false,
            None,
            None,
        )
        .await
        .unwrap();
        sess.set_evict_slow_streams(true);
        sess.set_slow_stream_timeout(Duration::from_millis(200));

        let target = TargetAddr::Domain(UOT_V2_MAGIC_HOST.to_string(), 0);
        let (_slow_send, mut slow_recv) = sess.open_stream(&target, false).await.unwrap();
        let (_fast_send, mut fast_recv) = sess.open_stream(&target, false).await.unwrap();

        // 慢流从不被读，快流也必须拿到它的数据。
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(3), fast_recv.read(&mut buf))
            .await
            .expect("fast stream was blocked by the slow stream")
            .unwrap();
        assert_eq!(&buf[..n], b"fast-ok");

        // 只有慢流被踢掉：服务端收到的是它的 cmdFIN。
        let fin_sid = tokio::time::timeout(Duration::from_secs(3), fin_rx)
            .await
            .expect("no cmdFIN for the evicted slow stream")
            .unwrap();
        assert!(!sess.is_closed(), "session must survive a slow stream");

        // 慢流把已经排队的数据排空，然后看到 EOF。
        let mut total = 0usize;
        let mut big = vec![0u8; 64 * 1024];
        loop {
            let n = tokio::time::timeout(Duration::from_secs(3), slow_recv.read(&mut big))
                .await
                .expect("evicted slow stream never reached EOF")
                .unwrap();
            if n == 0 {
                break;
            }
            total += n;
        }
        assert!(
            total > 0 && total < 400 * 512,
            "slow stream drained {total} bytes"
        );

        sess.close();
        let slow_sid = tokio::time::timeout(Duration::from_secs(3), srv)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fin_sid, slow_sid);
    }

    async fn read_anytls_auth_header(
        rd: &mut (impl tokio::io::AsyncRead + Unpin),
    ) -> std::io::Result<()> {
        let mut hdr = [0u8; 34];
        rd.read_exact(&mut hdr).await?;
        let pad = u16::from_be_bytes([hdr[32], hdr[33]]) as usize;
        let mut skip = vec![0u8; pad];
        rd.read_exact(&mut skip).await?;
        Ok(())
    }

    /// 偶发的单次心跳超时不得立刻关闭 `AnyTlsClient`，下一次心跳恢复后应重置失败计数并继续保活。
    #[tokio::test]
    async fn single_heartbeat_timeout_recovers_without_closing_client() {
        use protocol::anytls::{
            CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_SERVER_SETTINGS, CMD_SETTINGS, encode_frame,
            encode_string_map, read_frame,
        };
        use std::sync::atomic::AtomicUsize;

        let _ = rustls::crypto::ring::default_provider().install_default();
        let acceptor = test_tls_acceptor();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let heart_count = Arc::new(AtomicUsize::new(0));
        let heart_count_srv = heart_count.clone();

        let srv = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let heart_count = heart_count_srv.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    if read_anytls_auth_header(&mut tls).await.is_err() {
                        return;
                    }
                    while let Ok((hdr, _)) = read_frame(&mut tls).await {
                        match hdr.cmd {
                            CMD_SETTINGS => {
                                let settings = encode_string_map(&[("v", "2")]);
                                let _ = tls
                                    .write_all(
                                        &encode_frame(CMD_SERVER_SETTINGS, 0, &settings).unwrap(),
                                    )
                                    .await;
                                let _ = tls.flush().await;
                            }
                            CMD_HEART_REQUEST => {
                                let n = heart_count.fetch_add(1, Ordering::AcqRel) + 1;
                                // 第 1 次是握手探测；第 2 次故意不回模拟单次 5s 抖动；第 3 次恢复正常。
                                if n == 2 {
                                    continue;
                                }
                                let _ = tls
                                    .write_all(
                                        &encode_frame(CMD_HEART_RESPONSE, hdr.stream_id, &[])
                                            .unwrap(),
                                    )
                                    .await;
                                let _ = tls.flush().await;
                            }
                            _ => {}
                        }
                    }
                });
            }
        });

        let (client, _) = AnyTlsClient::connect(addr, "localhost", "pw", true)
            .await
            .unwrap();
        client.set_heartbeat_timeout(Duration::from_millis(120));
        let initial_seq = client.current_control_session().seq;

        assert!(
            client.refresh_rtt().await.is_none(),
            "first timeout must return None"
        );
        assert!(
            !client.is_closed(),
            "single heartbeat timeout must not close AnyTlsClient"
        );
        assert_eq!(
            client.current_control_session().seq,
            initial_seq,
            "single timeout should keep the existing control session"
        );
        assert!(client.close_reason().is_none());

        assert!(
            client.refresh_rtt().await.is_some(),
            "subsequent heartbeat must recover on the same control session"
        );
        assert!(!client.is_closed());
        assert_eq!(client.current_control_session().seq, initial_seq);

        client.close_all();
        srv.abort();
    }

    /// 同一条控制连接连续超时达到上限时，应静默重建控制连接而不拆掉 `AnyTlsClient`。
    #[tokio::test]
    async fn consecutive_heartbeat_timeouts_silently_rebuild_control_session() {
        use protocol::anytls::{
            CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_SERVER_SETTINGS, CMD_SETTINGS, encode_frame,
            encode_string_map, read_frame,
        };
        use std::sync::atomic::AtomicUsize;

        let _ = rustls::crypto::ring::default_provider().install_default();
        let acceptor = test_tls_acceptor();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let control_conns = Arc::new(AtomicUsize::new(0));
        let control_conns_srv = control_conns.clone();

        let srv = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let control_conns = control_conns_srv.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    if read_anytls_auth_header(&mut tls).await.is_err() {
                        return;
                    }
                    let mut conn_role = 0usize;
                    let mut seen_hearts = 0usize;
                    while let Ok((hdr, _)) = read_frame(&mut tls).await {
                        match hdr.cmd {
                            CMD_SETTINGS => {
                                let settings = encode_string_map(&[("v", "2")]);
                                let _ = tls
                                    .write_all(
                                        &encode_frame(CMD_SERVER_SETTINGS, 0, &settings).unwrap(),
                                    )
                                    .await;
                                let _ = tls.flush().await;
                            }
                            CMD_HEART_REQUEST => {
                                if conn_role == 0 {
                                    conn_role = control_conns.fetch_add(1, Ordering::AcqRel) + 1;
                                }
                                seen_hearts += 1;
                                // 第 1 条控制连接在握手后彻底黑洞；重建后的第 2 条正常应答。
                                if conn_role == 1 && seen_hearts > 1 {
                                    continue;
                                }
                                let _ = tls
                                    .write_all(
                                        &encode_frame(CMD_HEART_RESPONSE, hdr.stream_id, &[])
                                            .unwrap(),
                                    )
                                    .await;
                                let _ = tls.flush().await;
                            }
                            _ => {}
                        }
                    }
                });
            }
        });

        let (client, _) = AnyTlsClient::connect(addr, "localhost", "pw", true)
            .await
            .unwrap();
        client.set_heartbeat_timeout(Duration::from_millis(120));
        let initial_seq = client.current_control_session().seq;

        // 第 1 次超时容忍；第 2 次超时触发静默重建，客户端保持活着并切到新控制连接。
        assert!(client.refresh_rtt().await.is_none());
        assert!(!client.is_closed());
        assert!(
            client.refresh_rtt().await.is_some(),
            "recovery redial should succeed and return fresh RTT"
        );
        assert!(
            !client.is_closed(),
            "successful control recovery must keep AnyTlsClient alive"
        );
        assert_ne!(
            client.current_control_session().seq,
            initial_seq,
            "control session should be replaced after recovery"
        );
        assert!(client.close_reason().is_none());

        client.close_all();
        srv.abort();
    }

    /// 连续心跳超时且静默重建也失败时，必须关闭 `AnyTlsClient`、触发 `closed_rx` 并保留具体断线原因。
    #[tokio::test]
    async fn consecutive_timeouts_and_failed_recovery_close_client_with_reason() {
        use protocol::anytls::{
            CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_SERVER_SETTINGS, CMD_SETTINGS, encode_frame,
            encode_string_map, read_frame,
        };

        let _ = rustls::crypto::ring::default_provider().install_default();
        let acceptor = test_tls_acceptor();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_accept_tx, mut stop_accept_rx) = oneshot::channel::<()>();

        let srv = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = &mut stop_accept_rx => break,
                    res = listener.accept() => res,
                };
                let Ok((tcp, _)) = accepted else {
                    break;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    if read_anytls_auth_header(&mut tls).await.is_err() {
                        return;
                    }
                    let mut seen_hearts = 0usize;
                    while let Ok((hdr, _)) = read_frame(&mut tls).await {
                        match hdr.cmd {
                            CMD_SETTINGS => {
                                let settings = encode_string_map(&[("v", "2")]);
                                let _ = tls
                                    .write_all(
                                        &encode_frame(CMD_SERVER_SETTINGS, 0, &settings).unwrap(),
                                    )
                                    .await;
                                let _ = tls.flush().await;
                            }
                            CMD_HEART_REQUEST => {
                                seen_hearts += 1;
                                if seen_hearts == 1 {
                                    let _ = tls
                                        .write_all(
                                            &encode_frame(CMD_HEART_RESPONSE, hdr.stream_id, &[])
                                                .unwrap(),
                                        )
                                        .await;
                                    let _ = tls.flush().await;
                                }
                            }
                            _ => {}
                        }
                    }
                });
            }
            drop(listener);
        });

        let (client, _) = AnyTlsClient::connect(addr, "localhost", "pw", true)
            .await
            .unwrap();
        client.set_heartbeat_timeout(Duration::from_millis(120));
        let mut closed_rx = client.closed_rx();

        // 关掉服务端监听端口，模拟服务端彻底不可达。
        let _ = stop_accept_tx.send(());
        let _ = srv.await;

        assert!(client.refresh_rtt().await.is_none());
        assert!(!client.is_closed());
        assert!(client.refresh_rtt().await.is_none());
        assert!(
            client.is_closed(),
            "failed recovery must close AnyTlsClient"
        );
        assert!(
            *closed_rx.borrow_and_update(),
            "closed_rx must notify watchdog"
        );
        let reason = client
            .close_reason()
            .expect("close_reason must record the failure detail");
        assert!(
            reason.contains("心跳连续") && reason.contains("重建控制连接"),
            "unexpected close_reason: {reason}"
        );
    }

    /// 服务端在会话中途发送 `CMD_ALERT` 时，必须立刻关闭客户端并保留拒绝原因，不得再静默重拨。
    #[tokio::test]
    async fn server_alert_on_control_session_closes_immediately_without_redial() {
        use protocol::anytls::{
            CMD_ALERT, CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_SERVER_SETTINGS, CMD_SETTINGS,
            encode_frame, encode_string_map, read_frame,
        };
        use std::sync::atomic::AtomicUsize;

        let _ = rustls::crypto::ring::default_provider().install_default();
        let acceptor = test_tls_acceptor();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (send_alert_tx, send_alert_rx) = oneshot::channel::<()>();
        let send_alert_rx = Arc::new(tokio::sync::Mutex::new(Some(send_alert_rx)));
        let control_hearts = Arc::new(AtomicUsize::new(0));
        let control_hearts_srv = control_hearts.clone();

        let srv = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let send_alert_rx = send_alert_rx.clone();
                let control_hearts = control_hearts_srv.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    if read_anytls_auth_header(&mut tls).await.is_err() {
                        return;
                    }
                    while let Ok((hdr, _)) = read_frame(&mut tls).await {
                        match hdr.cmd {
                            CMD_SETTINGS => {
                                let settings = encode_string_map(&[("v", "2")]);
                                let _ = tls
                                    .write_all(
                                        &encode_frame(CMD_SERVER_SETTINGS, 0, &settings).unwrap(),
                                    )
                                    .await;
                                let _ = tls.flush().await;
                            }
                            CMD_HEART_REQUEST => {
                                let n = control_hearts.fetch_add(1, Ordering::AcqRel) + 1;
                                let _ = tls
                                    .write_all(
                                        &encode_frame(CMD_HEART_RESPONSE, hdr.stream_id, &[])
                                            .unwrap(),
                                    )
                                    .await;
                                let _ = tls.flush().await;
                                if n == 1
                                    && let Some(rx) = send_alert_rx.lock().await.take()
                                {
                                    let _ = rx.await;
                                    let _ = tls
                                        .write_all(
                                            &encode_frame(CMD_ALERT, 0, b"quota exceeded").unwrap(),
                                        )
                                        .await;
                                    let _ = tls.flush().await;
                                    let _ = tls.shutdown().await;
                                    return;
                                }
                            }
                            _ => {}
                        }
                    }
                });
            }
        });

        let (client, _) = AnyTlsClient::connect(addr, "localhost", "pw", true)
            .await
            .unwrap();
        let _ = send_alert_tx.send(());

        for _ in 0..100 {
            if client.needs_control_recovery() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(client.needs_control_recovery());
        assert!(client.refresh_rtt().await.is_none());
        assert!(client.is_closed());
        let reason = client
            .close_reason()
            .expect("CMD_ALERT must populate close_reason");
        assert!(reason.contains("quota exceeded"), "got: {reason}");
        assert_eq!(
            control_hearts.load(Ordering::Acquire),
            1,
            "CMD_ALERT must not trigger a recovery redial"
        );

        srv.abort();
    }
}
