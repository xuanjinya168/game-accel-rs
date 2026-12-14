use crate::StreamContext;
use anyhow::Result;
use bytes::Bytes;
use dashmap::DashMap;
use protocol::dedup::DedupWindow;
use protocol::domain::{AccessLogRecord, AccessOutcome};
use protocol::frame::{FLAG_GAME_MODE, TargetAddr, UdpFrame};
use protocol::pacer::{DatagramSendOutcome, UdpDupPacer};
use protocol::sniff::extract_root_domain;
use protocol::unix_now_secs as now_secs;
use quinn::Connection;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

pub(crate) const NAT_IDLE_TIMEOUT_SECS: u64 = 180;
/// 临时的 DNS 查询（`:53`）回收得更快，因为 QUIC/Hy2 数据报没有显式的流关闭信号，
/// 而且 Windows 每次查询都会开一个新的本地端口。
pub(crate) const NAT_DNS_IDLE_TIMEOUT_SECS: u64 = 15;
/// 每条连接上活跃 UDP NAT 套接字的硬上限，防止文件描述符和内存耗尽。
pub(crate) const MAX_NAT_ENTRIES: usize = 1024;
const SEQ_PAGE_SHIFT: usize = 10;
const SEQ_PAGE_LEN: usize = 1 << SEQ_PAGE_SHIFT; // 1024（每页惰性分配 2 KiB）
const SEQ_PAGE_COUNT: usize = 65_536 / SEQ_PAGE_LEN; // 64（全部 65536 个流 ID 最多 128 KiB）
/// 按流的 UDP 套接字缓冲（每个方向 512 KB；主 QUIC 监听器用 8 MB）。
const NAT_SOCKET_BUFFER: usize = 512 * 1024;

// 仅为突发下行临时扩大内核接收缓冲。全进程最多 8 个，避免按 NAT 容量预留。
// 这是请求值，实际大小由系统限制。只扩接收端，QUIC 队列和发送缓冲不变。
const BURST_RECV_BUFFER: usize = 4 * 1024 * 1024;
static BURST_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
const BURST_WINDOW: Duration = Duration::from_millis(4);
const BURST_HOLD: Duration = Duration::from_secs(1);

#[derive(Default)]
struct BurstWindow {
    start: Option<tokio::time::Instant>,
    packets: u32,
}

impl BurstWindow {
    fn observe(&mut self, now: tokio::time::Instant) -> bool {
        if self
            .start
            .is_none_or(|start| now.duration_since(start) > BURST_WINDOW)
        {
            self.start = Some(now);
            self.packets = 0;
        }
        self.packets += 1;
        if self.packets < 16 {
            return false;
        }
        self.start = None;
        true
    }
}

#[derive(Default)]
struct BurstBuffer {
    window: BurstWindow,
    permit: Option<tokio::sync::SemaphorePermit<'static>>,
    // 扩容中为到期时间，未扩容时为下一次允许申请的时间。
    deadline: Option<tokio::time::Instant>,
}

impl BurstBuffer {
    fn observe_bulk(&mut self, socket: &UdpSocket) {
        let now = tokio::time::Instant::now();
        if !self.window.observe(now) {
            return;
        }
        if self.permit.is_some() {
            self.deadline = Some(now + BURST_HOLD);
            return;
        }
        if self.deadline.is_some_and(|until| now < until) {
            return;
        }
        self.deadline = Some(now + BURST_HOLD);
        let Ok(permit) = BURST_SLOTS.try_acquire() else {
            return;
        };
        match socket2::SockRef::from(socket).set_recv_buffer_size(BURST_RECV_BUFFER) {
            Ok(()) => self.permit = Some(permit),
            Err(e) => debug!("UDP burst buffer unavailable: {e}"),
        }
    }

    fn cool_down(&mut self, socket: &UdpSocket) {
        self.deadline = Some(tokio::time::Instant::now() + BURST_HOLD);
        if self.permit.is_some() {
            match socket2::SockRef::from(socket).set_recv_buffer_size(NAT_SOCKET_BUFFER) {
                Ok(()) => self.permit = None,
                Err(e) => debug!("UDP burst buffer reset failed: {e}"),
            }
        }
    }

    async fn receive(
        &mut self,
        socket: &UdpSocket,
        buf: &mut [u8],
    ) -> std::io::Result<(usize, SocketAddr)> {
        while self.permit.is_some() {
            let deadline = self.deadline.expect("active burst has a deadline");
            if tokio::time::Instant::now() < deadline
                && let Ok(result) = tokio::time::timeout_at(deadline, socket.recv_from(buf)).await
            {
                return result;
            }
            self.cool_down(socket);
        }
        socket.recv_from(buf).await
    }
}

/// 按流的接收缓冲。GACL 把每个应答放在一个 QUIC 数据报里（不分片 UDP），
/// 所以大于 `max_datagram_size`（大约 1.2 到 1.45 KB）的本来就会被 `send_datagram_checked` 丢掉。
/// 2 KB 让 1024 条流大约占 2 MB，而不是 64 KB 缓冲时的大约 64 MB。
/// 超大应答会被丢弃：Linux 会截断（`n == buf.len()`），Windows 报 WSAEMSGSIZE（10040），
/// `is_recoverable_recv_error` 已经会跳过它。
const NAT_RECV_BUF: usize = 2048;

/// 每条 QUIC 连接独立持有域名转发任务。接收循环退出时取消未完成的解析，
/// 防止连接关闭后迟到的解析结果继续发包、持有 NAT 表。
#[derive(Default)]
pub(crate) struct DomainTasks(tokio::task::JoinSet<()>);

impl DomainTasks {
    pub(crate) fn try_spawn(&mut self, task: impl Future<Output = ()> + Send + 'static) -> bool {
        while let Some(result) = self.0.try_join_next() {
            if let Err(error) = result {
                warn!(%error, "UDP domain task failed");
            }
        }
        if self.0.len() >= 32 {
            return false;
        }
        self.0.spawn(task);
        true
    }
}

pub(crate) fn idle_timeout_for_port(port: u16) -> u64 {
    if port == 53 {
        NAT_DNS_IDLE_TIMEOUT_SECS
    } else {
        NAT_IDLE_TIMEOUT_SECS
    }
}

/// 保证 `map` 在 `max_entries` 之下还有空位放一条新的 NAT 项：
/// 先扫掉空闲过期的项，表仍然满了再清掉最久没活动的那一条。
pub(crate) fn evict_expired_or_oldest<K, V, F>(
    map: &DashMap<K, V>,
    max_entries: usize,
    now: u64,
    last_active_and_timeout: F,
) where
    K: Eq + std::hash::Hash + Copy,
    F: Fn(&V) -> (u64, u64),
{
    if map.len() < max_entries {
        return;
    }
    map.retain(|_, v| {
        let (last, timeout) = last_active_and_timeout(v);
        now.saturating_sub(last) < timeout
    });
    while map.len() >= max_entries {
        let oldest = map
            .iter()
            .min_by_key(|e| last_active_and_timeout(e.value()).0)
            .map(|e| *e.key());
        match oldest {
            Some(k) => {
                map.remove(&k);
            }
            None => break,
        }
    }
}

pub(crate) fn bind_nat_socket() -> std::io::Result<(std::net::UdpSocket, bool)> {
    use socket2::{Domain, Protocol, Socket, Type};
    let build = |domain: Domain, addr: SocketAddr| -> std::io::Result<std::net::UdpSocket> {
        let s = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        if domain == Domain::IPV6 {
            s.set_only_v6(false)?;
        }
        protocol::udp::disable_udp_connreset(&s)?;
        protocol::udp::tune_socket_buffers(&s, NAT_SOCKET_BUFFER, "server NAT flow", true);
        s.set_nonblocking(true)?;
        s.bind(&addr.into())?;
        Ok(s.into())
    };
    match build(Domain::IPV6, SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))) {
        Ok(s) => Ok((s, true)),
        Err(_) => Ok((
            build(Domain::IPV4, SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))?,
            false,
        )),
    }
}

/// 按连接的下行序号表，覆盖整个 `u16` 的 `flow_id` 空间，不做清退。
/// 惰性的 `2 KiB` 页（每页 `1024` 个 `AtomicU16`）让典型内存大约是 `5 KiB`，
/// 全部 `65,536` 个 `flow_id` 的最坏情况限制在 `128 KiB`。这样只要这条 QUIC 连接还活着，
/// 一条流的下行 `tx_seq` 就不会重置成 `0`（`flow_id` 绕回时，全新的客户端 `DedupWindow` 接受任何初始 `seq`）。
struct FlowSeqTable {
    pages: [std::sync::OnceLock<Box<[AtomicU16; SEQ_PAGE_LEN]>>; SEQ_PAGE_COUNT],
}

impl FlowSeqTable {
    fn new() -> Self {
        Self {
            pages: std::array::from_fn(|_| std::sync::OnceLock::new()),
        }
    }

    fn next_seq(&self, flow_id: u16) -> u16 {
        let idx = flow_id as usize;
        let page = self.pages[idx >> SEQ_PAGE_SHIFT].get_or_init(|| {
            let v: Vec<AtomicU16> = (0..SEQ_PAGE_LEN).map(|_| AtomicU16::new(0)).collect();
            v.try_into().expect("exact SEQ_PAGE_LEN")
        });
        page[idx & (SEQ_PAGE_LEN - 1)].fetch_add(1, Ordering::Relaxed)
    }
}

/// 跨 `NatEntry` 套接字重建保留的按流状态（即使 `recv_task` 已经从 `entries` 里删掉
/// 它那条死掉的 `NatEntry`），这样迟到的上游双发副本仍然会被去重。
struct FlowMeta {
    last_active: AtomicU64,
    idle_timeout_secs: AtomicU64,
    dup_enabled: AtomicBool,
    dedup: Mutex<DedupWindow>,
}

struct NatAliveGuard(Arc<AtomicBool>);

impl Drop for NatAliveGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

struct NatEntry {
    socket: Arc<UdpSocket>,
    dual_stack: bool,
    meta: Arc<FlowMeta>,
    alive: Arc<AtomicBool>,
    seen_full: AtomicBool,
    seen_targets: Mutex<HashSet<TargetAddr>>,
    recv_task: OnceLock<JoinHandle<()>>,
}

impl NatEntry {
    /// 按流的接收任务退出之后为 `false`（这只套接字不能再把应答送回客户端）。
    fn recv_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire) && self.recv_task.get().is_none_or(|h| !h.is_finished())
    }
}

impl Drop for NatEntry {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
        if let Some(h) = self.recv_task.take() {
            h.abort();
        }
    }
}

/// 限定在单条 QUIC 客户端连接上的全锥 NAT（NAT1）表。
pub struct FullConeNat {
    reaper: JoinHandle<()>,
    conn: Connection,
    pacer: UdpDupPacer,
    entries: Arc<DashMap<u16, Arc<NatEntry>>>,
    /// 即使没有 NAT 套接字，也把每个上游去重窗口保留到这条流过期。
    /// u16 的 ID 空间把这张稀疏表限制在每条连接 65,536 条记录。
    flow_metas: Arc<DashMap<u16, Arc<FlowMeta>>>,
    tx_seqs: Arc<FlowSeqTable>,
    create_lock: tokio::sync::Mutex<()>,
    ctx: Arc<StreamContext>,
    #[cfg(test)]
    injected_recv_errors: Arc<std::sync::atomic::AtomicU32>,
}

impl Drop for FullConeNat {
    fn drop(&mut self) {
        self.reaper.abort();
        self.entries.clear();
    }
}

impl FullConeNat {
    pub(crate) fn new(conn: Connection, pacer: UdpDupPacer, ctx: Arc<StreamContext>) -> Self {
        let entries: Arc<DashMap<u16, Arc<NatEntry>>> = Arc::new(DashMap::new());
        let flow_metas: Arc<DashMap<u16, Arc<FlowMeta>>> = Arc::new(DashMap::new());
        let tx_seqs = Arc::new(FlowSeqTable::new());

        let reaper_entries = entries.clone();
        let reaper_metas = flow_metas.clone();
        let reaper_conn = conn.clone();
        let reaper = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            loop {
                interval.tick().await;
                if reaper_conn.close_reason().is_some() {
                    reaper_entries.clear();
                    reaper_metas.clear();
                    break;
                }
                let now = now_secs();
                reaper_entries.retain(|_, entry| {
                    now.saturating_sub(entry.meta.last_active.load(Ordering::Relaxed))
                        < entry.meta.idle_timeout_secs.load(Ordering::Relaxed)
                });
                reaper_metas.retain(|fid, meta| {
                    reaper_entries.contains_key(fid)
                        || now.saturating_sub(meta.last_active.load(Ordering::Relaxed))
                            < meta.idle_timeout_secs.load(Ordering::Relaxed)
                });
            }
        });

        Self {
            reaper,
            conn,
            pacer,
            entries,
            flow_metas,
            tx_seqs,
            create_lock: tokio::sync::Mutex::new(()),
            ctx,
            #[cfg(test)]
            injected_recv_errors: Arc::new(std::sync::atomic::AtomicU32::new(0)),
        }
    }

    #[cfg(test)]
    pub(crate) fn local_port_of_flow(&self, flow_id: u16) -> Option<u16> {
        self.entries
            .get(&flow_id)
            .and_then(|e| e.socket.local_addr().ok().map(|a| a.port()))
    }

    #[cfg(test)]
    pub(crate) fn has_entry(&self, flow_id: u16) -> bool {
        self.entries.contains_key(&flow_id)
    }

    #[cfg(test)]
    pub(crate) fn advance_tx_seq_for_test(&self, flow_id: u16) -> u16 {
        self.tx_seqs.next_seq(flow_id)
    }

    #[cfg(test)]
    pub(crate) fn register_upstream_flow_for_test(&self, flow_id: u16, now: u64) {
        self.flow_meta_for_socket(flow_id, 443, now);
    }

    #[cfg(test)]
    pub(crate) fn socket_weak_of_flow(&self, flow_id: u16) -> Option<std::sync::Weak<UdpSocket>> {
        self.entries
            .get(&flow_id)
            .map(|e| Arc::downgrade(&e.socket))
    }

    #[cfg(test)]
    pub(crate) fn reap_expired_at(&self, now: u64) {
        self.entries.retain(|_, entry| {
            now.saturating_sub(entry.meta.last_active.load(Ordering::Relaxed))
                < entry.meta.idle_timeout_secs.load(Ordering::Relaxed)
        });
        self.flow_metas.retain(|fid, meta| {
            self.entries.contains_key(fid)
                || now.saturating_sub(meta.last_active.load(Ordering::Relaxed))
                    < meta.idle_timeout_secs.load(Ordering::Relaxed)
        });
    }

    #[cfg(test)]
    pub(crate) fn is_flow_alive(&self, flow_id: u16) -> bool {
        self.entries.get(&flow_id).is_some_and(|e| e.recv_alive())
    }

    #[cfg(test)]
    pub(crate) fn set_injected_recv_errors(&self, count: u32) {
        self.injected_recv_errors.store(count, Ordering::Release);
    }

    pub async fn handle_datagram(&self, raw: Bytes) -> Result<()> {
        let frame = UdpFrame::decode(raw)?;
        let target_port = match &frame.addr {
            TargetAddr::Ip(addr) => addr.port(),
            TargetAddr::Domain(_, port) => *port,
        };
        let entry = self.get_or_create_entry(frame.flow_id, target_port).await?;
        entry.meta.last_active.store(now_secs(), Ordering::Relaxed);
        entry
            .meta
            .idle_timeout_secs
            .fetch_max(idle_timeout_for_port(target_port), Ordering::Relaxed);

        let allow_dup = (frame.flags & FLAG_GAME_MODE) != 0;

        let is_new = {
            let mut dedup = entry.meta.dedup.lock().unwrap_or_else(|e| e.into_inner());
            dedup.check_and_insert(frame.seq)
        };
        if !is_new {
            return Ok(());
        }

        // 旧版线上标志仍有效。大包不再撤销同一流已声明的小包冗余能力。
        if allow_dup {
            entry.meta.dup_enabled.store(true, Ordering::Relaxed);
        }
        let dst = match &frame.addr {
            TargetAddr::Ip(addr) => *addr,
            TargetAddr::Domain(host, port) => {
                let resolved = crate::dns::resolve(host, *port)
                    .await?
                    .into_iter()
                    .find(|a| entry.dual_stack || a.is_ipv4());
                match resolved {
                    Some(addr) => addr,
                    None => {
                        warn!("failed to resolve udp target {host}:{port}");
                        return Ok(());
                    }
                }
            }
        };

        let send_addr = match (entry.dual_stack, dst) {
            (true, SocketAddr::V4(v4)) => {
                SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port())
            }
            (false, SocketAddr::V6(_)) => {
                debug!("dropping udp to {dst}: host has no IPv6 socket");
                return Ok(());
            }
            _ => dst,
        };
        let sent = match protocol::udp::try_send_to(&entry.socket, &frame.payload, send_addr) {
            protocol::udp::TrySend::Sent(n) => n,
            // 内核发送缓冲满了：丢掉这个数据报，而不是让一只套接字堵住
            // 这条连接共用的数据报循环（以及所有其他游戏流）。
            protocol::udp::TrySend::WouldBlock => return Ok(()),
            protocol::udp::TrySend::Failed(e) => {
                debug!(
                    "udp send to {send_addr} on flow {} failed: {e}",
                    frame.flow_id
                );
                return Ok(());
            }
        };
        self.ctx
            .counters
            .tx_bytes
            .fetch_add(sent as u64, Ordering::Relaxed);

        if self.ctx.state.is_access_log_enabled() && !entry.seen_full.load(Ordering::Relaxed) {
            let should_log = {
                let mut seen = entry.seen_targets.lock().unwrap_or_else(|e| e.into_inner());
                if seen.len() >= 64 {
                    entry.seen_full.store(true, Ordering::Relaxed);
                    false
                } else {
                    let inserted = !seen.contains(&frame.addr) && seen.insert(frame.addr.clone());
                    if seen.len() >= 64 {
                        entry.seen_full.store(true, Ordering::Relaxed);
                    }
                    inserted
                }
            };
            if should_log {
                let host_str = match &frame.addr {
                    TargetAddr::Ip(a) => a.ip().to_string(),
                    TargetAddr::Domain(host, _) => host.clone(),
                };
                self.ctx.state.record_access(AccessLogRecord {
                    link_id: self.ctx.link_id.clone(),
                    link_name: self.ctx.link_name.clone(),
                    client_ip: self.ctx.client_ip.clone(),
                    proto: "UDP".to_string(),
                    root_domain: extract_root_domain(&host_str),
                    target: frame.addr.to_host_port(),
                    tx_bytes: sent as u64,
                    rx_bytes: 0,
                    duration_ms: 0,
                    outcome: AccessOutcome::Ok,
                });
            }
        }
        Ok(())
    }

    fn flow_meta_for_socket(&self, flow_id: u16, target_port: u16, now: u64) -> Arc<FlowMeta> {
        let idle = idle_timeout_for_port(target_port);
        // 在映射项的锁里刷新，这样空闲回收器不能在查到窗口和把它挂到替换套接字之间把窗口摘掉。
        let meta = self
            .flow_metas
            .entry(flow_id)
            .and_modify(|meta| {
                let last = meta.last_active.load(Ordering::Relaxed);
                if now.saturating_sub(last) >= meta.idle_timeout_secs.load(Ordering::Relaxed) {
                    *meta.dedup.lock().unwrap_or_else(|e| e.into_inner()) = DedupWindow::new();
                    meta.dup_enabled.store(false, Ordering::Relaxed);
                    meta.idle_timeout_secs.store(idle, Ordering::Relaxed);
                } else {
                    meta.idle_timeout_secs.fetch_max(idle, Ordering::Relaxed);
                }
                meta.last_active.store(now, Ordering::Relaxed);
            })
            .or_insert_with(|| {
                Arc::new(FlowMeta {
                    last_active: AtomicU64::new(now),
                    idle_timeout_secs: AtomicU64::new(idle),
                    dup_enabled: AtomicBool::new(false),
                    dedup: Mutex::new(DedupWindow::new()),
                })
            });
        Arc::clone(meta.value())
    }

    async fn get_or_create_entry(&self, flow_id: u16, target_port: u16) -> Result<Arc<NatEntry>> {
        if let Some(existing) = self.entries.get(&flow_id)
            && existing.recv_alive()
        {
            return Ok(existing.clone());
        }

        let _guard = self.create_lock.lock().await;
        if let Some(existing) = self.entries.get(&flow_id).map(|e| e.clone()) {
            if existing.recv_alive() {
                return Ok(existing);
            }
            // 接收任务死了：`self.flow_metas` 里的 `FlowMeta` 仍然保留上游
            // `DedupWindow`，即使 `recv_task` 已经自己删掉了这一项。
            self.entries.remove(&flow_id);
        }

        let now = now_secs();
        evict_expired_or_oldest(&self.entries, MAX_NAT_ENTRIES, now, |entry| {
            (
                entry.meta.last_active.load(Ordering::Relaxed),
                entry.meta.idle_timeout_secs.load(Ordering::Relaxed),
            )
        });

        let (std_sock, dual_stack) = bind_nat_socket()?;
        let socket = Arc::new(UdpSocket::from_std(std_sock)?);
        let meta = self.flow_meta_for_socket(flow_id, target_port, now);
        let alive = Arc::new(AtomicBool::new(true));
        let entry = Arc::new(NatEntry {
            socket: socket.clone(),
            dual_stack,
            meta: meta.clone(),
            alive: alive.clone(),
            seen_full: AtomicBool::new(false),
            seen_targets: Mutex::new(HashSet::new()),
            recv_task: OnceLock::new(),
        });

        self.entries.insert(flow_id, entry.clone());
        let conn = self.conn.clone();
        let pacer = self.pacer.clone();
        let counters_rx = self.ctx.counters.clone();
        let entries_rx = Arc::downgrade(&self.entries);
        let tx_seqs_rx = self.tx_seqs.clone();
        // 重要：捕获 `Weak<NatEntry>`，绝不要 `Arc<NatEntry>`。这样从 `self.entries` 里拿掉这一项
        // （空闲回收或容量清退）会立刻丢掉 `NatEntry`，跑 `NatEntry::drop()`（`h.abort()`），并释放操作系统套接字。
        let entry_weak = Arc::downgrade(&entry);
        #[cfg(test)]
        let injected_rx = self.injected_recv_errors.clone();
        let handle = tokio::spawn(async move {
            let _alive_guard = NatAliveGuard(alive);
            let mut buf = vec![0u8; NAT_RECV_BUF];
            let mut burst = BurstBuffer::default();
            let mut err_tracker = protocol::udp::RecvErrorTracker::new();
            loop {
                #[cfg(test)]
                if injected_rx
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                    .is_ok()
                {
                    let sim = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
                    match err_tracker.on_err(&sim) {
                        protocol::udp::RecvErrorAction::Continue => continue,
                        protocol::udp::RecvErrorAction::AbortSession => break,
                    }
                }

                match burst.receive(&socket, &mut buf).await {
                    Ok((n, _)) if n >= buf.len() => {
                        err_tracker.on_ok();
                        // 可能被截断（Linux）：绝不转发一个损坏的数据报。
                        debug!(
                            "dropping oversized udp reply on flow {flow_id} (>= {NAT_RECV_BUF} B)"
                        );
                        continue;
                    }
                    Ok((n, src_addr)) => {
                        err_tracker.on_ok();
                        let src_addr =
                            SocketAddr::new(src_addr.ip().to_canonical(), src_addr.port());
                        meta.last_active.store(now_secs(), Ordering::Relaxed);
                        counters_rx.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                        let duplicate = meta.dup_enabled.load(Ordering::Relaxed)
                            && protocol::pacer::small_datagram(n);
                        let bulk = n >= protocol::pacer::BULK_THRESHOLD;
                        if bulk {
                            burst.observe_bulk(&socket);
                        }
                        #[cfg(test)]
                        if bulk {
                            counters_rx
                                .bulk_udp_received
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        let seq = tx_seqs_rx.next_seq(flow_id);

                        let flags = if duplicate { FLAG_GAME_MODE } else { 0 };
                        if let Ok(encoded) = UdpFrame::encode_parts(
                            flow_id,
                            seq,
                            flags,
                            &TargetAddr::Ip(src_addr),
                            &buf[..n],
                        ) {
                            let outcome = if bulk {
                                protocol::pacer::send_bulk_datagram(&conn, encoded).await
                            } else {
                                pacer.send(&conn, encoded, duplicate)
                            };
                            #[cfg(test)]
                            if bulk && outcome == DatagramSendOutcome::Accepted {
                                counters_rx
                                    .bulk_quic_accepted
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            if outcome == DatagramSendOutcome::QueueFull {
                                burst.cool_down(&socket);
                            }
                            if outcome == DatagramSendOutcome::Closed {
                                break;
                            }
                        }
                    }
                    Err(e) => match err_tracker.on_err(&e) {
                        protocol::udp::RecvErrorAction::Continue => {
                            debug!("transient udp recv error on flow {flow_id}: {e}");
                            continue;
                        }
                        protocol::udp::RecvErrorAction::AbortSession => {
                            warn!(
                                "udp recv on flow {flow_id} exiting after {} error(s) ({e}); next send will rebuild",
                                err_tracker.streak().max(1)
                            );
                            break;
                        }
                    },
                }
            }
            if let Some(entries) = entries_rx.upgrade() {
                entries.remove_if(&flow_id, |_, cur| {
                    std::ptr::eq(Arc::as_ptr(cur), entry_weak.as_ptr())
                });
            }
        });

        entry
            .recv_task
            .set(handle)
            .expect("one receiver per NAT entry");
        Ok(entry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn burst_buffer_has_a_cooldown_and_releases_its_permit() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut burst = super::BurstBuffer::default();
        for _ in 0..16 {
            burst.observe_bulk(&socket);
        }
        assert!(burst.permit.is_some());
        burst.cool_down(&socket);
        assert!(burst.permit.is_none());
        for _ in 0..16 {
            burst.observe_bulk(&socket);
        }
        assert!(burst.permit.is_none());
    }

    #[test]
    fn burst_window_needs_sustained_fast_arrivals() {
        let mut window = super::BurstWindow::default();
        let now = tokio::time::Instant::now();
        for n in 0..64 {
            assert!(!window.observe(now + super::BURST_WINDOW * n));
        }
        let now = now + super::BURST_WINDOW * 65;
        for _ in 0..15 {
            assert!(!window.observe(now));
        }
        assert!(window.observe(now + super::BURST_WINDOW));
        assert!(!window.observe(now + super::BURST_WINDOW));
    }

    #[tokio::test]
    async fn domain_tasks_are_bounded_and_cancelled_on_disconnect() {
        let mut tasks = DomainTasks::default();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<()>(1);
        for _ in 0..32 {
            let tx = tx.clone();
            assert!(tasks.try_spawn(async move { tx.closed().await }));
        }
        drop(tx);
        assert!(!tasks.try_spawn(async {}));
        drop(tasks);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), rx.recv())
                .await
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn dns_port_uses_short_timeout_and_other_ports_use_full_timeout() {
        assert_eq!(idle_timeout_for_port(53), NAT_DNS_IDLE_TIMEOUT_SECS);
        assert_eq!(idle_timeout_for_port(443), NAT_IDLE_TIMEOUT_SECS);
        assert_eq!(idle_timeout_for_port(3074), NAT_IDLE_TIMEOUT_SECS);
    }

    #[test]
    fn evict_sweeps_expired_dns_before_evicting_oldest_active() {
        let map: DashMap<u16, (u64, u64)> = DashMap::new();
        // 流 1：DNS 流，最后活动在 t=100（t=120 时已过期，因为 20 >= 15）
        map.insert(1, (100, NAT_DNS_IDLE_TIMEOUT_SECS));
        // 流 2：游戏流，最后活动在 t=105（t=120 时还活着）
        map.insert(2, (105, NAT_IDLE_TIMEOUT_SECS));
        // 流 3：游戏流，最后活动在 t=115（t=120 时还活着）
        map.insert(3, (115, NAT_IDLE_TIMEOUT_SECS));

        // 上限是 3：扫掉过期的流 1 就能腾出一个槽，不用动还活着的流 2。
        evict_expired_or_oldest(&map, 3, 120, |&(last, timeout)| (last, timeout));
        assert!(!map.contains_key(&1));
        assert!(map.contains_key(&2));
        assert!(map.contains_key(&3));

        // 再在 t=118 加入流 4（长度为 3，全都还活着）。上限 3 必须清掉最老的（流 2）。
        map.insert(4, (118, NAT_IDLE_TIMEOUT_SECS));
        evict_expired_or_oldest(&map, 3, 120, |&(last, timeout)| (last, timeout));
        assert_eq!(map.len(), 2);
        assert!(!map.contains_key(&2));
        assert!(map.contains_key(&3));
        assert!(map.contains_key(&4));
    }

    #[test]
    fn flow_seq_table_retains_monotonic_seq_across_all_65536_flow_ids() {
        let table = FlowSeqTable::new();
        for s in 0..105u16 {
            assert_eq!(table.next_seq(77), s);
        }
        // 填满全部 65,536 个流 ID（超过旧的 4096 上限）——流 77 绝不能重置成 0。
        for fid in 0..=u16::MAX {
            if fid != 77 {
                assert_eq!(table.next_seq(fid), 0);
            }
        }
        assert_eq!(table.next_seq(77), 105);
        assert_eq!(table.next_seq(77), 106);
    }
}
