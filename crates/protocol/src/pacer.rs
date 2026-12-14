use bytes::Bytes;
use quinn::{Connection, SendDatagramError};
use std::cmp::{Ordering as CmpOrdering, Reverse};
use std::collections::BinaryHeap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tracing::{debug, warn};

/// 只按原始载荷长度选择候选，是否实际发送副本由丢包率、配置和队列余量决定。
pub fn small_datagram(len: usize) -> bool {
    len < 200
}

pub const BULK_THRESHOLD: usize = 512;
const DUP_RESERVE: usize = crate::DATAGRAM_SEND_BUFFER / 4;
const ORIGINAL_RESERVE: usize = 2048;

/// 共享入口不能等待。大包拥塞时为后续短报文保留少量空间，分片包整组判定。
pub fn admit_datagram(payload_len: usize, encoded_len: usize, available: usize) -> bool {
    payload_len < BULK_THRESHOLD || available >= encoded_len.saturating_add(ORIGINAL_RESERVE)
}

fn bulk_wait(rtt: Duration) -> Duration {
    (rtt / 8).clamp(Duration::from_millis(1), Duration::from_millis(5))
}

const LOSS_SAMPLE_INTERVAL: Duration = Duration::from_secs(2);
const ADAPTIVE_HOLD_DURATION: Duration = Duration::from_secs(15);
const MIN_LOST_PACKETS_TO_TRIGGER: u64 = 2;
const LOSS_RATIO_THRESHOLD: f64 = 0.005; // 阈值 0.5%
const PACER_QUEUE_CAP: usize = 2048;
/// 已经晚了这么久的副本（例如运行时或链路卡住之后）对实时数据没有价值，
/// 只会把新包从 128 KB 的数据报队列里挤出去。
const STALE_DUP_THRESHOLD: Duration = Duration::from_millis(25);
/// 每次 flush 最多发出的副本数，避免卡顿积压一次性灌进队列。
const MAX_FLUSH_BURST: usize = 32;
/// 负反馈：双发开启后，丢包不应继续上升。若连续样本的丢包超过开启时基线的
/// `WORSENING_FACTOR` 倍（并且仍高于绝对下限），副本很可能在喂拥塞：冷却一段时间再退开。
const WORSENING_FACTOR: f64 = 1.5;
const WORSENING_FLOOR_BPS: u32 = 100; // 1.0%，绝对下限
const WORSENING_SAMPLES: u32 = 2;
const DUP_BACKOFF_DURATION: Duration = Duration::from_secs(30);

struct ScheduledDup {
    due: Instant,
    seq: u64,
    pkt: Bytes,
}

impl PartialEq for ScheduledDup {
    fn eq(&self, other: &Self) -> bool {
        self.due == other.due && self.seq == other.seq
    }
}
impl Eq for ScheduledDup {}

impl PartialOrd for ScheduledDup {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

impl Ord for ScheduledDup {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        self.due
            .cmp(&other.due)
            .then_with(|| self.seq.cmp(&other.seq))
    }
}

/// 确定性的、按丢包自适应的双发控制器。
/// 干净链路上 UDP 双发保持关闭（零冗余带宽，也没有固定的副本节奏）。
/// 采样窗口里 QUIC 测到丢包率不低于 0.5% 且至少丢了 2 个包时，开启保护性双发，
/// 并在 15 秒干净迟滞之后才关掉。若开启期间丢包还在变差（副本在喂拥塞的瓶颈），
/// 会提前退开并进入冷却。
#[derive(Debug)]
struct AdaptiveDupPolicy {
    prev_sent: u64,
    prev_lost: u64,
    hold_until: Option<Instant>,
    engaged_bps: u32,
    worse_streak: u32,
    backoff_until: Option<Instant>,
}

impl AdaptiveDupPolicy {
    fn new() -> Self {
        Self {
            prev_sent: 0,
            prev_lost: 0,
            hold_until: None,
            engaged_bps: 0,
            worse_streak: 0,
            backoff_until: None,
        }
    }

    fn update(&mut self, sent_packets: u64, lost_packets: u64, now: Instant) -> (bool, u32) {
        let delta_sent = sent_packets.saturating_sub(self.prev_sent);
        let delta_lost = lost_packets.saturating_sub(self.prev_lost);
        self.prev_sent = sent_packets;
        self.prev_lost = lost_packets;

        let loss_ratio = if delta_sent > 0 {
            (delta_lost as f64 / delta_sent as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let loss_bps = (loss_ratio * 10_000.0).round() as u32;

        if let Some(until) = self.backoff_until {
            if now < until {
                return (false, loss_bps);
            }
            self.backoff_until = None;
        }

        let engaged = self.hold_until.is_some();
        if engaged {
            let worse_limit =
                ((self.engaged_bps as f64) * WORSENING_FACTOR).max(WORSENING_FLOOR_BPS as f64);
            if (loss_bps as f64) > worse_limit {
                self.worse_streak += 1;
            } else {
                self.worse_streak = 0;
            }
            if self.worse_streak >= WORSENING_SAMPLES {
                self.hold_until = None;
                self.worse_streak = 0;
                self.backoff_until = Some(now + DUP_BACKOFF_DURATION);
                warn!(
                    "adaptive UDP dual-send backing off: loss rose to {loss_bps} bps while engaged (baseline {} bps)",
                    self.engaged_bps
                );
                return (false, loss_bps);
            }
        }

        if delta_lost >= MIN_LOST_PACKETS_TO_TRIGGER && loss_ratio >= LOSS_RATIO_THRESHOLD {
            if !engaged {
                self.engaged_bps = loss_bps;
                self.worse_streak = 0;
            }
            self.hold_until = Some(now + ADAPTIVE_HOLD_DURATION);
            return (true, loss_bps);
        }

        if let Some(until) = self.hold_until {
            if now < until {
                return (true, loss_bps);
            }
            self.hold_until = None;
            self.worse_streak = 0;
        }
        (false, loss_bps)
    }
}

/// 从 `heap` 弹出所有到期副本，丢掉过期的（晚于 `STALE_DUP_THRESHOLD`），
/// 并通过 `send` 最多发出 `MAX_FLUSH_BURST` 个。`send` 报告连接已断时返回 `false`。
fn flush_due<F>(
    heap: &mut BinaryHeap<Reverse<ScheduledDup>>,
    now: Instant,
    stale_dropped: &mut u64,
    mut send: F,
) -> bool
where
    F: FnMut(Bytes) -> bool,
{
    let mut sent = 0usize;
    while let Some(top) = heap.peek() {
        if top.0.due > now || sent >= MAX_FLUSH_BURST {
            break;
        }
        let item = heap.pop().expect("peeked").0;
        if now.saturating_duration_since(item.due) > STALE_DUP_THRESHOLD {
            *stale_dropped += 1;
            continue;
        }
        if !send(item.pkt) {
            return false;
        }
        sent += 1;
    }
    true
}

/// 按连接隔离、按丢包自适应、零拷贝的 UDP 副本节拍器。
/// - 用每条 QUIC 连接一个后台节拍任务，替换按包 `tokio::spawn`。
/// - 每 2 秒通过 `conn.stats().path` 看实时 QUIC 路径丢包，只有真检测到丢包才发副本
///   （健康链路上关闭）。
/// - 开启时加 2–5ms 的轻微抖动延迟，避免死板的周期节奏。
#[derive(Clone)]
pub struct UdpDupPacer {
    tx: mpsc::Sender<(Instant, Bytes)>,
    dup_active: Arc<AtomicBool>,
    loss_bps: Arc<AtomicU32>,
    jitter_seq: Arc<AtomicU64>,
}

impl UdpDupPacer {
    pub fn spawn(conn: Connection) -> Self {
        let (tx, mut rx) = mpsc::channel::<(Instant, Bytes)>(PACER_QUEUE_CAP);
        let dup_active = Arc::new(AtomicBool::new(false));
        let loss_bps = Arc::new(AtomicU32::new(0));
        let dup_flag = dup_active.clone();
        let loss_slot = loss_bps.clone();

        tokio::spawn(async move {
            let mut loss_tick = tokio::time::interval(LOSS_SAMPLE_INTERVAL);
            loss_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut policy = AdaptiveDupPolicy::new();
            let mut heap: BinaryHeap<Reverse<ScheduledDup>> = BinaryHeap::new();
            let mut order_seq: u64 = 0;
            let mut stale_dropped: u64 = 0;
            let mut stale_reported: u64 = 0;

            loop {
                let next_due = heap.peek().map(|r| r.0.due);
                tokio::select! {
                    _ = loss_tick.tick() => {
                        if conn.close_reason().is_some() {
                            break;
                        }
                        let st = conn.stats().path;
                        let (active, bps) = policy.update(st.sent_packets, st.lost_packets, Instant::now());
                        if !active {
                            // 已关闭（或正在退开）：队列里的副本不再需要。
                            heap.clear();
                        }
                        if stale_dropped != stale_reported {
                            debug!("dual-send pacer discarded {} stale duplicates so far", stale_dropped);
                            stale_reported = stale_dropped;
                        }
                        loss_slot.store(bps, Ordering::Relaxed);
                        let prev = dup_flag.swap(active, Ordering::Relaxed);
                        if active != prev {
                            debug!(
                                "adaptive UDP dual-send {} (sent={}, lost={}, bps={})",
                                if active { "ENGAGED" } else { "DISENGAGED" },
                                st.sent_packets,
                                st.lost_packets,
                                bps
                            );
                        }
                    }
                    item = rx.recv() => {
                        let Some((due, pkt)) = item else {
                            break;
                        };
                        if conn.close_reason().is_some() {
                            break;
                        }
                        if dup_flag.load(Ordering::Relaxed) && heap.len() < PACER_QUEUE_CAP {
                            order_seq = order_seq.wrapping_add(1);
                            heap.push(Reverse(ScheduledDup { due, seq: order_seq, pkt }));
                        }
                    }
                    _ = async {
                        match next_due {
                            Some(due) => tokio::time::sleep_until(due).await,
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        let alive = flush_due(&mut heap, Instant::now(), &mut stale_dropped, |pkt| {
                            // 拥塞时先舍弃副本，不让它挤掉仍在排队的原包。
                            if conn.datagram_send_buffer_space() < DUP_RESERVE + pkt.len() {
                                return true;
                            }
                            match conn.send_datagram(pkt) {
                                Ok(()) => true,
                                Err(SendDatagramError::ConnectionLost(_)) => false,
                                Err(e) => {
                                    debug!("dup datagram skipped: {e}");
                                    true
                                }
                            }
                        });
                        if !alive {
                            return;
                        }
                        if !heap.is_empty() {
                            // 达到突发上限：先让新流量和其他分支跑。
                            tokio::task::yield_now().await;
                        }
                    }
                }
            }
        });

        Self {
            tx,
            dup_active,
            loss_bps,
            jitter_seq: Arc::new(AtomicU64::new(0x9e37_79b9_7f4a_7c15)),
        }
    }

    /// 这条连接上，按丢包自适应的 UDP 双发当前是否开启。
    pub fn is_dup_active(&self) -> bool {
        self.dup_active.load(Ordering::Relaxed)
    }

    /// 最近一次采样的丢包率，单位是基点（`100` 表示 `1.0%`）。
    pub fn loss_bps(&self) -> u32 {
        self.loss_bps.load(Ordering::Relaxed)
    }

    /// 干净链路和大包直接转移所有权，只有确实需要双发时才增加引用。
    pub fn send(&self, conn: &Connection, pkt: Bytes, eligible: bool) -> DatagramSendOutcome {
        self.send_using(pkt, eligible, |pkt| send_datagram_outcome(conn, pkt))
    }

    fn send_using(
        &self,
        pkt: Bytes,
        eligible: bool,
        send: impl FnOnce(Bytes) -> DatagramSendOutcome,
    ) -> DatagramSendOutcome {
        if !eligible || !self.is_dup_active() {
            return send(pkt);
        }
        let outcome = send(pkt.clone());
        if outcome == DatagramSendOutcome::Accepted {
            self.schedule_dup(pkt);
        }
        outcome
    }

    /// 只有 QUIC 路径丢包已经打开自适应双发时，才调度一份零拷贝的 `Bytes` 副本。
    /// 干净路径上只做一次 relaxed 原子读，然后立刻返回。
    pub fn schedule_dup(&self, pkt: Bytes) {
        if !self.dup_active.load(Ordering::Relaxed) {
            return;
        }
        // 轻量 splitmix 风格抖动，落在 [2, 5] 毫秒（节奏不僵，且避免副本同时入队）
        let n = self.jitter_seq.fetch_add(1, Ordering::Relaxed);
        let mixed = n.wrapping_mul(0x517c_c1b7_2722_0a95);
        let delay_ms = 2 + ((mixed >> 32) % 4);
        let _ = self
            .tx
            .try_send((Instant::now() + Duration::from_millis(delay_ms), pkt));
    }
}

/// 安全地发送一个 QUIC 数据报：只有底层 QUIC 连接已经丢失时才返回 `false`。
/// 单个超大包（`TooLarge`）只记日志并丢掉，不会拆掉 UDP 会话。
pub fn send_datagram_checked(conn: &Connection, pkt: Bytes) -> bool {
    send_datagram_outcome(conn, pkt) != DatagramSendOutcome::Closed
}

#[derive(Debug, PartialEq, Eq)]
pub enum DatagramSendOutcome {
    Accepted,
    Dropped,
    QueueFull,
    Oversized,
    Closed,
}

pub fn send_datagram_outcome(conn: &Connection, pkt: Bytes) -> DatagramSendOutcome {
    classify_send(conn, conn.send_datagram(pkt))
}

/// 仅用于独立的批量流接收任务，不能在共享转发循环中等待。
/// 队列满时给 QUIC 一次短暂的排空机会，避免下载包挤掉已排队的小包。
pub async fn send_bulk_datagram(conn: &Connection, pkt: Bytes) -> DatagramSendOutcome {
    let send = conn.send_datagram_wait(pkt);
    tokio::pin!(send);
    // 快路径不创建计时器，仅在实际排队时读取 RTT。
    if let std::task::Poll::Ready(result) =
        std::future::poll_fn(|cx| std::task::Poll::Ready(send.as_mut().poll(cx))).await
    {
        return classify_send(conn, result);
    }
    match tokio::time::timeout(bulk_wait(conn.rtt()), send).await {
        Ok(result) => classify_send(conn, result),
        Err(_) => DatagramSendOutcome::QueueFull,
    }
}

fn classify_send(conn: &Connection, result: Result<(), SendDatagramError>) -> DatagramSendOutcome {
    match result {
        Ok(()) => DatagramSendOutcome::Accepted,
        Err(SendDatagramError::ConnectionLost(_)) => DatagramSendOutcome::Closed,
        Err(SendDatagramError::TooLarge) => {
            // 限速：应用若持续发超大包，不限速会把日志打满。
            static DROPPED: AtomicU64 = AtomicU64::new(0);
            static LAST_WARN_SECS: AtomicU64 = AtomicU64::new(0);
            let dropped = DROPPED.fetch_add(1, Ordering::Relaxed) + 1;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let last = LAST_WARN_SECS.load(Ordering::Relaxed);
            if now >= last + 10
                && LAST_WARN_SECS
                    .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            {
                warn!(
                    "dropped oversized UDP datagram (> QUIC max_datagram_size {:?}); {dropped} dropped so far",
                    conn.max_datagram_size()
                );
            }
            DatagramSendOutcome::Oversized
        }
        Err(e) => {
            debug!("datagram send ignored: {e}");
            DatagramSendOutcome::Dropped
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn congestion_policy_uses_size_and_path_delay() {
        assert!(small_datagram(199));
        assert!(!small_datagram(200));
        assert!(admit_datagram(60, 82, 0));
        assert!(!admit_datagram(512, 540, 2587));
        assert!(admit_datagram(512, 540, 2588));
        assert_eq!(bulk_wait(Duration::ZERO), Duration::from_millis(1));
        assert_eq!(
            bulk_wait(Duration::from_millis(24)),
            Duration::from_millis(3)
        );
        assert_eq!(bulk_wait(Duration::from_secs(1)), Duration::from_millis(5));
    }

    #[test]
    fn only_accepted_game_packets_on_lossy_paths_get_copies() {
        let (tx, mut rx) = mpsc::channel(4);
        let pacer = UdpDupPacer {
            tx,
            dup_active: Arc::new(AtomicBool::new(false)),
            loss_bps: Arc::new(AtomicU32::new(0)),
            jitter_seq: Arc::new(AtomicU64::new(0)),
        };
        for (loss, game) in [(false, true), (true, false)] {
            pacer.dup_active.store(loss, Ordering::Relaxed);
            pacer.send_using(Bytes::from(vec![7; 80]), game, |pkt| {
                assert!(pkt.is_unique());
                DatagramSendOutcome::Accepted
            });
        }
        for outcome in [DatagramSendOutcome::Dropped, DatagramSendOutcome::Closed] {
            pacer.send_using(Bytes::from_static(b"failed"), true, |_| outcome);
        }
        assert!(rx.try_recv().is_err());
        pacer.send_using(Bytes::from_static(b"game"), true, |_| {
            DatagramSendOutcome::Accepted
        });
        assert_eq!(rx.try_recv().unwrap().1.as_ref(), b"game");
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn adaptive_policy_stays_off_on_clean_and_isolated_loss() {
        let mut p = AdaptiveDupPolicy::new();
        let t0 = Instant::now();

        // 干净路径：500 个里丢 0 个
        assert_eq!(p.update(500, 0, t0), (false, 0));
        // 孤立的单个丢包（低于 MIN_LOST_PACKETS_TO_TRIGGER）
        assert!(!p.update(1000, 1, t0 + Duration::from_secs(2)).0);
        // 比例很小：2000 个里丢 2 个（0.1% < 0.5%）
        assert_eq!(p.update(3000, 3, t0 + Duration::from_secs(4)), (false, 10));
    }

    #[test]
    fn adaptive_policy_engages_on_loss_and_holds_hysteresis() {
        let mut p = AdaptiveDupPolicy::new();
        let t0 = Instant::now();

        assert_eq!(p.update(100, 0, t0), (false, 0));

        // 200 个里丢 3 个（1.5% >= 0.5%），立刻开启
        let t1 = t0 + Duration::from_secs(2);
        assert_eq!(p.update(300, 3, t1), (true, 150));

        // 下一个窗口完全干净，但仍在 15 秒保持窗口内，保持开启
        assert_eq!(p.update(500, 3, t1 + Duration::from_secs(10)), (true, 0));

        // 15 秒干净窗口过去后，自动关闭
        assert_eq!(p.update(700, 3, t1 + Duration::from_secs(16)), (false, 0));
    }

    #[test]
    fn adaptive_policy_backs_off_when_loss_worsens_while_engaged() {
        let mut p = AdaptiveDupPolicy::new();
        let t0 = Instant::now();
        assert_eq!(p.update(1000, 0, t0), (false, 0));
        // 以 1.0% 丢包开启（1000 个里丢 10 个）。
        let (on, bps) = p.update(2000, 10, t0 + Duration::from_secs(2));
        assert!(on);
        assert_eq!(bps, 100);
        // 双发期间丢包升到 3% 再升到 4%：连续两个变差样本，退开。
        assert!(p.update(3000, 40, t0 + Duration::from_secs(4)).0);
        assert_eq!(
            p.update(4000, 80, t0 + Duration::from_secs(6)),
            (false, 400)
        );
        // 冷却期内即使丢包仍然很高，也不得重新开启。
        assert!(!p.update(5000, 130, t0 + Duration::from_secs(8)).0);
        // 冷却结束后可以再次开启。
        let later = t0 + Duration::from_secs(6) + DUP_BACKOFF_DURATION + Duration::from_secs(1);
        assert!(p.update(6000, 160, later).0);
    }

    #[test]
    fn adaptive_policy_does_not_back_off_when_loss_stays_flat() {
        let mut p = AdaptiveDupPolicy::new();
        let t0 = Instant::now();
        assert!(p.update(1000, 20, t0).0); // 2% 丢包
        for i in 1..6u64 {
            // 丢包稳定在 2%：副本有帮助，保持开启。
            assert!(
                p.update(
                    1000 + i * 1000,
                    20 + i * 20,
                    t0 + Duration::from_secs(2 * i)
                )
                .0
            );
        }
    }

    #[test]
    fn flush_drops_stale_duplicates_and_caps_bursts() {
        let t0 = Instant::now();
        let now = t0 + Duration::from_secs(1);
        let mut heap: BinaryHeap<Reverse<ScheduledDup>> = BinaryHeap::new();
        // 100 个很久以前就到期的副本（进程卡了大约 1 秒）：全部过期。
        for i in 0..100u64 {
            heap.push(Reverse(ScheduledDup {
                due: t0 + Duration::from_millis(i),
                seq: i,
                pkt: Bytes::from_static(b"old"),
            }));
        }
        // 50 个刚刚到期的副本（新鲜），外加 1 个还在将来。
        for i in 0..50u64 {
            heap.push(Reverse(ScheduledDup {
                due: now - Duration::from_millis(1),
                seq: 1000 + i,
                pkt: Bytes::from_static(b"fresh"),
            }));
        }
        heap.push(Reverse(ScheduledDup {
            due: now + Duration::from_millis(3),
            seq: 9999,
            pkt: Bytes::from_static(b"future"),
        }));

        let mut stale = 0u64;
        let mut sent: Vec<Bytes> = Vec::new();
        assert!(flush_due(&mut heap, now, &mut stale, |p| {
            sent.push(p);
            true
        }));
        assert_eq!(stale, 100, "all stale duplicates are discarded, not sent");
        assert_eq!(sent.len(), MAX_FLUSH_BURST, "burst is capped");
        assert!(sent.iter().all(|p| p == &Bytes::from_static(b"fresh")));

        // 第二次 flush 把剩下的新鲜副本发出去，绝不发将来那个。
        sent.clear();
        assert!(flush_due(&mut heap, now, &mut stale, |p| {
            sent.push(p);
            true
        }));
        assert_eq!(sent.len(), 50 - MAX_FLUSH_BURST);
        assert_eq!(heap.len(), 1);
    }

    #[test]
    fn pacer_heap_orders_earliest_due_first() {
        let t0 = Instant::now();
        let mut heap: BinaryHeap<Reverse<ScheduledDup>> = BinaryHeap::new();
        heap.push(Reverse(ScheduledDup {
            due: t0 + Duration::from_millis(5),
            seq: 1,
            pkt: Bytes::from_static(b"late"),
        }));
        heap.push(Reverse(ScheduledDup {
            due: t0 + Duration::from_millis(2),
            seq: 2,
            pkt: Bytes::from_static(b"early"),
        }));
        assert_eq!(heap.pop().unwrap().0.pkt, Bytes::from_static(b"early"));
        assert_eq!(heap.pop().unwrap().0.pkt, Bytes::from_static(b"late"));
    }
}
