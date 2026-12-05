use crate::StreamContext;
use anyhow::Result;
use bytes::Bytes;
use dashmap::DashMap;
use protocol::dedup::DedupWindow;
use protocol::domain::{AccessLogRecord, AccessOutcome};
use protocol::frame::{FLAG_GAME_MODE, TargetAddr, UdpFrame};
use protocol::pacer::{DatagramSendOutcome, UdpDupPacer, send_datagram_outcome};
use protocol::sniff::extract_root_domain;
use protocol::unix_now_secs as now_secs;
use quinn::Connection;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

pub(crate) const NAT_IDLE_TIMEOUT_SECS: u64 = 180;
/// Ephemeral DNS queries (`:53`) are reaped much sooner because QUIC/Hy2 datagrams
/// carry no explicit flow-close signal and Windows opens a new local port per query.
pub(crate) const NAT_DNS_IDLE_TIMEOUT_SECS: u64 = 15;
/// Hard per-connection cap on active UDP NAT sockets to prevent FD/memory exhaustion.
pub(crate) const MAX_NAT_ENTRIES: usize = 1024;
const SEQ_PAGE_SHIFT: usize = 10;
const SEQ_PAGE_LEN: usize = 1 << SEQ_PAGE_SHIFT; // 1024 (`2 KiB` per lazy page)
const SEQ_PAGE_COUNT: usize = 65_536 / SEQ_PAGE_LEN; // 64 (`128 KiB` max for all 65,536 flow IDs)
/// Per-flow UDP socket buffer (512 KB each direction; main QUIC listener uses 8 MB).
const NAT_SOCKET_BUFFER: usize = 512 * 1024;
/// Per-flow receive buffer. GACL carries each reply in ONE QUIC datagram (no UDP
/// fragmentation), so anything above `max_datagram_size` (~1.2-1.45 KB) is dropped by
/// `send_datagram_checked` anyway. 2 KB keeps 1024 flows at ~2 MB instead of ~64 MB with a
/// 64 KB buffer. Oversized replies are discarded: Linux truncates them (`n == buf.len()`),
/// Windows reports WSAEMSGSIZE (10040), which `is_recoverable_recv_error` already skips.
const NAT_RECV_BUF: usize = 2048;

pub(crate) fn idle_timeout_for_port(port: u16) -> u64 {
    if port == 53 {
        NAT_DNS_IDLE_TIMEOUT_SECS
    } else {
        NAT_IDLE_TIMEOUT_SECS
    }
}

/// Ensure `map` has room for a new NAT entry below `max_entries`:
/// first sweeps idle-expired entries, then evicts the least-recently-active entry
/// if the table is still at capacity.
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

/// Connection-scoped downlink sequence table covering the entire `u16` `flow_id` space
/// without eviction. Lazy `2 KiB` pages (`1024` `AtomicU16`s per page) keep typical memory
/// at `~5 KiB` and bound the worst case across all `65,536` `flow_id`s to `128 KiB`, so
/// a flow's downlink `tx_seq` never resets to `0` while that QUIC connection stays alive
/// (and a brand-new client `DedupWindow` on `flow_id` wraparound accepts any initial `seq`).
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

/// Per-flow state retained across `NatEntry` socket rebuilds (even after `recv_task` removes
/// its dead `NatEntry` from `entries`) so late upstream dual-send copies are still deduplicated.
struct FlowMeta {
    last_active: AtomicU64,
    idle_timeout_secs: AtomicU64,
    game_mode: AtomicBool,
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
    seen_targets: Mutex<HashSet<String>>,
    recv_task: Mutex<Option<JoinHandle<()>>>,
}

impl NatEntry {
    /// `false` once the per-flow receive task has exited (the socket can no longer
    /// deliver replies back to the client).
    fn recv_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
            && self
                .recv_task
                .lock()
                .map(|g| g.as_ref().is_none_or(|h| !h.is_finished()))
                .unwrap_or(true)
    }
}

impl Drop for NatEntry {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
        if let Ok(mut guard) = self.recv_task.lock()
            && let Some(h) = guard.take()
        {
            h.abort();
        }
    }
}

/// Full Cone NAT (NAT1) table scoped to a single QUIC client connection.
pub struct FullConeNat {
    conn: Connection,
    pacer: UdpDupPacer,
    entries: Arc<DashMap<u16, Arc<NatEntry>>>,
    /// Keep each upstream dedup window until its flow expires, even without a NAT socket.
    /// The u16 ID space bounds this sparse table to 65,536 records per connection.
    flow_metas: Arc<DashMap<u16, Arc<FlowMeta>>>,
    tx_seqs: Arc<FlowSeqTable>,
    create_lock: tokio::sync::Mutex<()>,
    ctx: Arc<StreamContext>,
    #[cfg(test)]
    injected_recv_errors: Arc<std::sync::atomic::AtomicU32>,
}

impl FullConeNat {
    pub(crate) fn new(conn: Connection, pacer: UdpDupPacer, ctx: Arc<StreamContext>) -> Self {
        let entries: Arc<DashMap<u16, Arc<NatEntry>>> = Arc::new(DashMap::new());
        let flow_metas: Arc<DashMap<u16, Arc<FlowMeta>>> = Arc::new(DashMap::new());
        let tx_seqs = Arc::new(FlowSeqTable::new());

        let reaper_entries = entries.clone();
        let reaper_metas = flow_metas.clone();
        let reaper_conn = conn.clone();
        tokio::spawn(async move {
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

        let is_game = (frame.flags & FLAG_GAME_MODE) != 0;
        entry.meta.game_mode.store(is_game, Ordering::Relaxed);

        let is_new = {
            let mut dedup = entry.meta.dedup.lock().unwrap_or_else(|e| e.into_inner());
            dedup.check_and_insert(frame.seq)
        };
        if !is_new {
            return Ok(());
        }

        let (domain_host, dst) = match frame.addr {
            TargetAddr::Ip(addr) => (None, addr),
            TargetAddr::Domain(host, port) => {
                let resolved = crate::dns::resolve(&host, port)
                    .await?
                    .into_iter()
                    .find(|a| entry.dual_stack || a.is_ipv4());
                match resolved {
                    Some(addr) => (Some(host), addr),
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
            // Kernel send buffer full: drop this datagram instead of stalling the shared
            // per-connection datagram loop (every other game flow) behind one socket.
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
            let (host_str, target_str) = match domain_host {
                Some(h) => {
                    let t = format!("{h}:{}", dst.port());
                    (h, t)
                }
                None => (dst.ip().to_string(), dst.to_string()),
            };
            let should_log = {
                let mut seen = entry.seen_targets.lock().unwrap_or_else(|e| e.into_inner());
                if seen.len() >= 64 {
                    entry.seen_full.store(true, Ordering::Relaxed);
                    false
                } else {
                    let inserted = seen.insert(target_str.clone());
                    if seen.len() >= 64 {
                        entry.seen_full.store(true, Ordering::Relaxed);
                    }
                    inserted
                }
            };
            if should_log {
                self.ctx.state.record_access(AccessLogRecord {
                    link_id: self.ctx.link_id.clone(),
                    link_name: self.ctx.link_name.clone(),
                    client_ip: self.ctx.client_ip.clone(),
                    proto: "UDP".to_string(),
                    root_domain: extract_root_domain(&host_str),
                    target: target_str,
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
        // Refresh under the map entry lock so the idle reaper cannot unlink the window
        // between looking it up and attaching it to a replacement socket.
        let meta = self
            .flow_metas
            .entry(flow_id)
            .and_modify(|meta| {
                let last = meta.last_active.load(Ordering::Relaxed);
                if now.saturating_sub(last) >= meta.idle_timeout_secs.load(Ordering::Relaxed) {
                    *meta.dedup.lock().unwrap_or_else(|e| e.into_inner()) = DedupWindow::new();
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
                    game_mode: AtomicBool::new(false),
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
            // Receive task died: `FlowMeta` in `self.flow_metas` still preserves upstream
            // `DedupWindow` even if `recv_task` already removed this entry itself.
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
            recv_task: Mutex::new(None),
        });

        self.entries.insert(flow_id, entry.clone());
        let conn = self.conn.clone();
        let pacer = self.pacer.clone();
        let counters_rx = self.ctx.counters.clone();
        let entries_rx = self.entries.clone();
        let tx_seqs_rx = self.tx_seqs.clone();
        // IMPORTANT: capture a `Weak<NatEntry>`, NEVER an `Arc<NatEntry>`, so removing the
        // entry from `self.entries` (idle reaper / capacity eviction) drops `NatEntry`
        // immediately, runs `NatEntry::drop()` (`h.abort()`), and releases the OS socket.
        let entry_weak = Arc::downgrade(&entry);
        #[cfg(test)]
        let injected_rx = self.injected_recv_errors.clone();
        let handle = tokio::spawn(async move {
            let _alive_guard = NatAliveGuard(alive);
            let mut buf = vec![0u8; NAT_RECV_BUF];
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

                match socket.recv_from(&mut buf).await {
                    Ok((n, _)) if n >= buf.len() => {
                        err_tracker.on_ok();
                        // Possibly truncated (Linux): never forward a corrupted datagram.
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
                        let is_game = meta.game_mode.load(Ordering::Relaxed);
                        #[cfg(test)]
                        if !is_game {
                            counters_rx
                                .bulk_udp_received
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        let seq = tx_seqs_rx.next_seq(flow_id);

                        let payload = Bytes::copy_from_slice(&buf[..n]);
                        let flags = if is_game { FLAG_GAME_MODE } else { 0 };
                        let frame = UdpFrame {
                            flow_id,
                            seq,
                            flags,
                            addr: TargetAddr::Ip(src_addr),
                            payload,
                        };
                        if let Ok(encoded) = frame.encode() {
                            let outcome = send_datagram_outcome(&conn, encoded.clone());
                            #[cfg(test)]
                            if !is_game && outcome == DatagramSendOutcome::Accepted {
                                counters_rx
                                    .bulk_quic_accepted
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            if outcome == DatagramSendOutcome::Closed {
                                break;
                            }
                            if is_game && n < 200 {
                                pacer.schedule_dup(encoded);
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
            entries_rx.remove_if(&flow_id, |_, cur| {
                std::ptr::eq(Arc::as_ptr(cur), entry_weak.as_ptr())
            });
        });

        *entry.recv_task.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
        Ok(entry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_port_uses_short_timeout_and_other_ports_use_full_timeout() {
        assert_eq!(idle_timeout_for_port(53), NAT_DNS_IDLE_TIMEOUT_SECS);
        assert_eq!(idle_timeout_for_port(443), NAT_IDLE_TIMEOUT_SECS);
        assert_eq!(idle_timeout_for_port(3074), NAT_IDLE_TIMEOUT_SECS);
    }

    #[test]
    fn evict_sweeps_expired_dns_before_evicting_oldest_active() {
        let map: DashMap<u16, (u64, u64)> = DashMap::new();
        // Flow 1: DNS flow, last active at t=100 (expired at t=120 because 20 >= 15)
        map.insert(1, (100, NAT_DNS_IDLE_TIMEOUT_SECS));
        // Flow 2: Game flow, last active at t=105 (still alive at t=120)
        map.insert(2, (105, NAT_IDLE_TIMEOUT_SECS));
        // Flow 3: Game flow, last active at t=115 (still alive at t=120)
        map.insert(3, (115, NAT_IDLE_TIMEOUT_SECS));

        // Cap = 3: sweeping expired flow 1 frees a slot without touching active flow 2.
        evict_expired_or_oldest(&map, 3, 120, |&(last, timeout)| (last, timeout));
        assert!(!map.contains_key(&1));
        assert!(map.contains_key(&2));
        assert!(map.contains_key(&3));

        // Now add flow 4 at t=118 (len=3, all active). Cap = 3 must evict oldest (flow 2).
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
        // Populate all 65,536 flow IDs (> 4096 old cap) — flow 77 must NEVER reset to 0.
        for fid in 0..=u16::MAX {
            if fid != 77 {
                assert_eq!(table.next_seq(fid), 0);
            }
        }
        assert_eq!(table.next_seq(77), 105);
        assert_eq!(table.next_seq(77), 106);
    }
}
