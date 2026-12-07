//! 给 `quinn` 用的 Brutal 拥塞控制器（`ControllerFactory`）。能容忍策略性丢包，并带队列保护。
//! 专给高 RTT、有策略性丢包的跨境链路的 TCP 批量车道：
//! - 用 5 秒滑动窗口统计 ACK 和丢包，补偿非拥塞的策略性丢包，避免像 BBR/CUBIC 那样把吞吐打垮。
//! - 按配置的目标速率（`target_mbps`，限制在 `1..=1000` Mbps）跑，丢包补偿上限 2.5 倍
//!   （`MIN_ACK_RATE = 0.40`）。`quinn` 的 `Controller` 调的是 `cwnd`
//!   （干净路径上留 1.5 倍 BDP，给 ACK 聚合），不是严格的逐包 pacing。
//! - 队列保护：平滑 RTT 比最近的 `min_rtt` 高出 `min_rtt * 0.5 + 20ms`
//!   （即 `rtt > min_rtt * 1.5 + 20ms`，说明是真的瓶颈排队，不是随机丢包；
//!   以前更松，是 `min_rtt * 2 + 40ms`）时，按 `min_rtt` 和 `0.5` 倍目标速率
//!   （1.0 倍 BDP）重算 `cwnd`，让窗口真的缩小、把队列排空，保护同机的游戏 UDP 延迟。
//!   排队期间，30 秒刷新计时器不会把 `min_rtt` 往上改。
//! - 持续拥塞回退后，最短 `cwnd` 会保持一小段时间，避免下一个 ACK 立刻把恢复抵消掉。

use quinn::congestion::{Controller, ControllerFactory};
use quinn_proto::RttEstimator;
use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

const WINDOW_SLOTS: usize = 5;
const MIN_ACK_RATE: f64 = 0.40; // 丢包补偿上限：1 / 0.40 = 2.5 倍目标速率
const MIN_CWND_PACKETS: u64 = 10;
const MAX_CWND_BYTES: u64 = 32 * 1024 * 1024;
const MIN_RTT_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
/// 队列保护的触发条件：`smoothed_rtt > min_rtt * (1 + QUEUE_RTT_REL_MARGIN) + QUEUE_RTT_ABS_MARGIN`。
/// 例如 50ms 路径是 95ms（以前 140ms）；200ms 路径是 320ms（以前 440ms）。
/// 更早收敛，批量车道就不会给同路的游戏流留那么深的排队。
const QUEUE_RTT_REL_MARGIN: f64 = 0.5;
const QUEUE_RTT_ABS_MARGIN: Duration = Duration::from_millis(20);
const QUEUE_THROTTLE_FACTOR: f64 = 0.50;
const PROBE_RTT_DURATION: Duration = Duration::from_millis(200);
const PROBE_RTT_RETRY_COOLDOWN: Duration = Duration::from_secs(5);
const PERSISTENT_BACKOFF_MIN: Duration = Duration::from_millis(200);
const PERSISTENT_BACKOFF_MAX: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, Default)]
struct PktSlot {
    sec: u64,
    acked_bytes: u64,
    lost_bytes: u64,
}

/// 为每条连接创建 Brutal 拥塞控制器的工厂。
#[derive(Debug, Clone)]
pub struct BrutalConfig {
    target_bps: u64,
}

impl BrutalConfig {
    /// 创建目标为 `mbps` 兆比特/秒的 Brutal 配置（限制在 `1..=1000` Mbps）。
    pub fn new(mbps: u32) -> Self {
        let clamped = mbps.clamp(1, 1000) as u64;
        Self {
            target_bps: clamped * 1_000_000 / 8,
        }
    }

    pub fn target_bps(&self) -> u64 {
        self.target_bps
    }
}

impl ControllerFactory for BrutalConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(BrutalController::new(self.target_bps, now, current_mtu))
    }
}

const LANE_UNDECIDED_BBR: u8 = 0;
const LANE_PINNED_BBR: u8 = 1;
const LANE_TCP_BRUTAL: u8 = 2;

/// 一条服务端 QUIC 连接实际使用的拥塞控制。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerLaneCc {
    /// 监听器没用 Brutal（`--brutal-mbps == 0`），或者这条连接还没认证。
    DefaultBbr,
    /// 这条连接声明了数据报（游戏 UDP 和经代理的 HTTP/3 下载都走它），
    /// 所以不可逆地钉在 BBR 上，流量再大也不能升到 Brutal。
    PinnedBbr,
    /// 已认证、只跑 TCP 流的专用车道（`max_datagram_size == None`）：用 Brutal。
    TcpBrutal,
}

/// 服务端按车道隔离的 Brutal 工厂：
/// - 握手和伪装阶段，每条连接都从 BBR 开始（`LANE_UNDECIDED_BBR`）。
/// - 认证之后，[`configure_server_conn_cc`] 看协商出来的 QUIC 数据报能力：
///   - `conn.max_datagram_size().is_some()`（游戏 UDP 和 HTTP/3 下载共用的 UDP 车道）
///     **不可逆地钉在 BBR**（`LANE_PINNED_BBR`），并发的 HTTP/3 下载不能把 UDP 车道换成 Brutal。
///   - `conn.max_datagram_size().is_none()`（专用 TCP 车道）切到 Brutal（`LANE_TCP_BRUTAL`）。
#[derive(Debug, Clone)]
pub struct ServerBrutalConfig {
    brutal: BrutalConfig,
}

impl ServerBrutalConfig {
    pub fn new(mbps: u32) -> Self {
        Self {
            brutal: BrutalConfig::new(mbps),
        }
    }
}

impl ControllerFactory for ServerBrutalConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let bbr = Arc::new(quinn::congestion::BbrConfig::default()).build(now, current_mtu);
        Box::new(LaneBrutalController {
            bbr,
            brutal: BrutalController::new(self.brutal.target_bps, now, current_mtu),
            mode: Arc::new(AtomicU8::new(LANE_UNDECIDED_BBR)),
        })
    }
}

/// 给刚认证的服务端 QUIC 连接判定车道，并锁死拥塞控制。
/// 能发数据报的 UDP 车道用 `PinnedBbr`；关掉数据报的专用 TCP 车道才用 `TcpBrutal`。
pub fn configure_server_conn_cc(conn: &quinn::Connection) -> ServerLaneCc {
    let any = conn.congestion_state().into_any();
    let Ok(ctrl) = any.downcast::<LaneBrutalController>() else {
        return ServerLaneCc::DefaultBbr;
    };
    if conn.max_datagram_size().is_some() {
        ctrl.pin_bbr();
        ServerLaneCc::PinnedBbr
    } else {
        ctrl.enable_brutal()
    }
}

/// 查询一条服务端 QUIC 连接当前的拥塞控制模式。
pub fn inspect_server_conn_cc(conn: &quinn::Connection) -> ServerLaneCc {
    let any = conn.congestion_state().into_any();
    match any.downcast::<LaneBrutalController>() {
        Ok(ctrl) => ctrl.current_mode(),
        Err(_) => ServerLaneCc::DefaultBbr,
    }
}

struct LaneBrutalController {
    bbr: Box<dyn Controller>,
    brutal: BrutalController,
    mode: Arc<AtomicU8>,
}

impl LaneBrutalController {
    fn pin_bbr(&self) {
        self.mode.store(LANE_PINNED_BBR, Ordering::Release);
    }

    fn enable_brutal(&self) -> ServerLaneCc {
        match self.mode.compare_exchange(
            LANE_UNDECIDED_BBR,
            LANE_TCP_BRUTAL,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) | Err(LANE_TCP_BRUTAL) => ServerLaneCc::TcpBrutal,
            Err(_) => ServerLaneCc::PinnedBbr,
        }
    }

    fn current_mode(&self) -> ServerLaneCc {
        match self.mode.load(Ordering::Acquire) {
            LANE_PINNED_BBR => ServerLaneCc::PinnedBbr,
            LANE_TCP_BRUTAL => ServerLaneCc::TcpBrutal,
            _ => ServerLaneCc::DefaultBbr,
        }
    }

    fn is_pinned_bbr(&self) -> bool {
        self.mode.load(Ordering::Relaxed) == LANE_PINNED_BBR
    }

    fn uses_brutal(&self) -> bool {
        self.mode.load(Ordering::Relaxed) == LANE_TCP_BRUTAL
    }
}

impl Controller for LaneBrutalController {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.bbr.on_sent(now, bytes, last_packet_number);
        if !self.is_pinned_bbr() {
            self.brutal.on_sent(now, bytes, last_packet_number);
        }
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.bbr.on_ack(now, sent, bytes, app_limited, rtt);
        if !self.is_pinned_bbr() {
            self.brutal.on_ack(now, sent, bytes, app_limited, rtt);
        }
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.bbr
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
        if !self.is_pinned_bbr() {
            self.brutal
                .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.bbr
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
        if !self.is_pinned_bbr() {
            self.brutal
                .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.bbr.on_mtu_update(new_mtu);
        self.brutal.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        if self.uses_brutal() {
            self.brutal.window()
        } else {
            self.bbr.window()
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            bbr: self.bbr.clone_box(),
            brutal: self.brutal.clone(),
            mode: self.mode.clone(),
        })
    }

    fn initial_window(&self) -> u64 {
        self.bbr.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[derive(Debug, Clone)]
struct BrutalController {
    target_bps: u64,
    mtu: u64,
    initial_cwnd: u64,
    started_at: Instant,
    slots: [PktSlot; WINDOW_SLOTS],
    min_rtt: Option<Duration>,
    min_rtt_at: Instant,
    probe_started_at: Option<Instant>,
    probe_rtt_until: Option<Instant>,
    probe_min_rtt: Option<Duration>,
    probe_retry_after: Option<Instant>,
    smoothed_rtt: Duration,
    backoff_until: Option<Instant>,
    cwnd: u64,
}

impl BrutalController {
    fn new(target_bps: u64, now: Instant, current_mtu: u16) -> Self {
        let mtu = (current_mtu as u64).max(1200);
        let init_rtt = Duration::from_millis(100);
        let init_cwnd = Self::compute_cwnd(target_bps, 1.0, false, init_rtt, init_rtt, mtu);
        Self {
            target_bps,
            mtu,
            initial_cwnd: init_cwnd,
            started_at: now,
            slots: [PktSlot::default(); WINDOW_SLOTS],
            min_rtt: None,
            min_rtt_at: now,
            probe_started_at: None,
            probe_rtt_until: None,
            probe_min_rtt: None,
            probe_retry_after: None,
            smoothed_rtt: init_rtt,
            backoff_until: None,
            cwnd: init_cwnd,
        }
    }

    fn min_cwnd(&self) -> u64 {
        self.mtu.saturating_mul(MIN_CWND_PACKETS)
    }

    fn slot_mut(&mut self, now: Instant) -> &mut PktSlot {
        let sec = now.saturating_duration_since(self.started_at).as_secs();
        let idx = (sec as usize) % WINDOW_SLOTS;
        let slot = &mut self.slots[idx];
        if slot.sec != sec {
            *slot = PktSlot {
                sec,
                acked_bytes: 0,
                lost_bytes: 0,
            };
        }
        slot
    }

    fn ack_rate(&self, now: Instant) -> f64 {
        let cur_sec = now.saturating_duration_since(self.started_at).as_secs();
        let mut acked: u64 = 0;
        let mut lost: u64 = 0;
        for slot in &self.slots {
            if slot.sec <= cur_sec && cur_sec.saturating_sub(slot.sec) < WINDOW_SLOTS as u64 {
                acked = acked.saturating_add(slot.acked_bytes);
                lost = lost.saturating_add(slot.lost_bytes);
            }
        }
        let total = acked.saturating_add(lost);
        if total < self.mtu * 4 {
            return 1.0;
        }
        (acked as f64 / total as f64).clamp(MIN_ACK_RATE, 1.0)
    }

    fn is_queuing(&self) -> bool {
        let Some(min_rtt) = self.min_rtt else {
            return false;
        };
        let threshold = min_rtt
            .saturating_add(min_rtt.mul_f64(QUEUE_RTT_REL_MARGIN))
            .saturating_add(QUEUE_RTT_ABS_MARGIN);
        self.smoothed_rtt > threshold
    }

    fn record_rtt_sample(
        &mut self,
        now: Instant,
        sent: Instant,
        smoothed_rtt: Duration,
        packet_rtt: Duration,
    ) {
        self.smoothed_rtt = smoothed_rtt;

        // 有界的低窗口 ProbeRTT 进行中时，只接受探测开始之后发出的包的逐包 RTT
        //（那时 cwnd 已经压到 min_cwnd），避免探测前的 EWMA 滞后污染 `smoothed_rtt`。
        // 探测窗口结束仍没有合格样本时，保留旧的 min_rtt，退出 ProbeRTT，冷却后再试。
        if let (Some(probe_start), Some(until)) = (self.probe_started_at, self.probe_rtt_until) {
            if sent >= probe_start {
                let sample = packet_rtt.max(Duration::from_millis(1));
                self.probe_min_rtt = Some(match self.probe_min_rtt {
                    Some(prev) => prev.min(sample),
                    None => sample,
                });
            }
            if now >= until {
                if let Some(probed) = self.probe_min_rtt.take() {
                    self.min_rtt = Some(probed);
                    self.min_rtt_at = now;
                    self.probe_retry_after = None;
                } else {
                    self.probe_retry_after = Some(now + PROBE_RTT_RETRY_COOLDOWN);
                }
                self.probe_started_at = None;
                self.probe_rtt_until = None;
            }
            return;
        }

        match self.min_rtt {
            None => {
                self.min_rtt = Some(smoothed_rtt);
                self.min_rtt_at = now;
            }
            Some(m) if smoothed_rtt <= m => {
                self.min_rtt = Some(smoothed_rtt);
                self.min_rtt_at = now;
                self.probe_retry_after = None;
            }
            Some(_) => {
                // min_rtt 过期（超过 30 秒没有更低的样本）后，开一段有界的低窗口 ProbeRTT
                //（至少 2 倍 smoothed_rtt，限制在 200ms..1s，让 min_cwnd 下发出的包来得及走完一个往返）。
                let retry_ready = self.probe_retry_after.is_none_or(|t| now >= t);
                if retry_ready
                    && now.saturating_duration_since(self.min_rtt_at) > MIN_RTT_REFRESH_INTERVAL
                {
                    let probe_len = self
                        .smoothed_rtt
                        .saturating_mul(2)
                        .clamp(PROBE_RTT_DURATION, Duration::from_secs(1));
                    self.probe_started_at = Some(now);
                    self.probe_rtt_until = Some(now + probe_len);
                    self.probe_min_rtt = None;
                }
            }
        }
    }

    fn compute_cwnd(
        target_bps: u64,
        ack_rate: f64,
        queuing: bool,
        smoothed_rtt: Duration,
        min_rtt: Duration,
        mtu: u64,
    ) -> u64 {
        let (effective_bps, base_rtt, bdp_gain) = if queuing {
            // 排空队列：按传播时延 min_rtt（不是被排队抬高的 RTT）和 1.0 倍 BDP 限速，
            // 让 cwnd 真的降到干净路径窗口以下。
            ((target_bps as f64) * QUEUE_THROTTLE_FACTOR, min_rtt, 1.0)
        } else {
            // 1.5 倍 BDP 在 QUIC ACK 聚合下把管道填满，同时限制队列深度
            (
                (target_bps as f64) / ack_rate.clamp(MIN_ACK_RATE, 1.0),
                smoothed_rtt,
                1.5,
            )
        };
        let rtt_secs = base_rtt.as_secs_f64().clamp(0.005, 2.0);
        let raw = (effective_bps * rtt_secs * bdp_gain) as u64;
        let min_cwnd = mtu.saturating_mul(MIN_CWND_PACKETS);
        raw.clamp(min_cwnd, MAX_CWND_BYTES)
    }

    fn refresh_cwnd(&mut self, now: Instant) {
        if let Some(until) = self.backoff_until {
            if now < until {
                self.cwnd = self.min_cwnd();
                return;
            }
            self.backoff_until = None;
        }
        if let Some(until) = self.probe_rtt_until
            && now < until
        {
            self.cwnd = self.min_cwnd();
            return;
        }
        let ack_rate = self.ack_rate(now);
        let queuing = self.is_queuing();
        let min_rtt = self.min_rtt.unwrap_or(self.smoothed_rtt);
        self.cwnd = Self::compute_cwnd(
            self.target_bps,
            ack_rate,
            queuing,
            self.smoothed_rtt,
            min_rtt,
            self.mtu,
        );
    }
    fn on_ack_sample(&mut self, now: Instant, sent: Instant, bytes: u64, smoothed_rtt: Duration) {
        let packet_rtt = now.saturating_duration_since(sent);
        self.record_rtt_sample(now, sent, smoothed_rtt, packet_rtt);
        let slot = self.slot_mut(now);
        slot.acked_bytes = slot.acked_bytes.saturating_add(bytes);
        self.refresh_cwnd(now);
    }
}

impl Controller for BrutalController {
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.on_ack_sample(now, sent, bytes, rtt.get());
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        let slot = self.slot_mut(now);
        slot.lost_bytes = slot.lost_bytes.saturating_add(lost_bytes);
        if is_persistent_congestion {
            // 持续拥塞（多次 PTO）：把最小安全 cwnd 保持大约 2 个 RTT
            //（限制在 200ms..1s），避免下一个 ACK 立刻把回退抵消掉。
            let hold = self
                .smoothed_rtt
                .saturating_mul(2)
                .clamp(PERSISTENT_BACKOFF_MIN, PERSISTENT_BACKOFF_MAX);
            self.backoff_until = Some(now + hold);
            self.cwnd = self.min_cwnd();
        } else {
            self.refresh_cwnd(now);
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = (new_mtu as u64).max(1200);
        let min_cwnd = self.min_cwnd();
        if self.cwnd < min_cwnd {
            self.cwnd = min_cwnd;
        }
    }

    fn window(&self) -> u64 {
        self.cwnd
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.initial_cwnd
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brutal_compensates_policy_loss_and_drains_on_queuing() {
        let t0 = Instant::now();
        // 80 Mbps 等于 10 MB/s
        let cfg = BrutalConfig::new(80);
        assert_eq!(cfg.target_bps(), 10_000_000);
        let mut ctrl = BrutalController::new(cfg.target_bps(), t0, 1200);
        let init_win = ctrl.initial_window();
        ctrl.record_rtt_sample(t0, t0, Duration::from_millis(50), Duration::from_millis(50));

        // 干净路径：10 MB/s * 0.05s * 1.5 = 750_000 字节
        ctrl.slot_mut(t0).acked_bytes = 100_000;
        ctrl.refresh_cwnd(t0);
        let clean_cwnd = ctrl.window();
        assert_eq!(clean_cwnd, 750_000);
        assert_eq!(ctrl.initial_window(), init_win);

        // 20% 非拥塞丢包（RTT 仍是 50ms）：ack_rate = 0.8，cwnd 放大 1.25 倍
        ctrl.slot_mut(t0).lost_bytes = 25_000;
        ctrl.refresh_cwnd(t0);
        let loss_cwnd = ctrl.window();
        assert!(
            loss_cwnd > clean_cwnd,
            "expected loss compensation: {loss_cwnd} <= {clean_cwnd}"
        );

        // 持续瓶颈排队（RTT 从 50ms 跳到 200ms，超过 50*1.5 + 20 = 95ms）：
        // 队列保护按 min_rtt（50ms）* 0.5 倍 * 1.0 BDP = 250_000 字节，确实小于干净路径的 cwnd
        let t_queue = t0 + Duration::from_secs(1);
        ctrl.record_rtt_sample(
            t_queue,
            t_queue - Duration::from_millis(200),
            Duration::from_millis(200),
            Duration::from_millis(200),
        );
        ctrl.refresh_cwnd(t_queue);
        let queued_cwnd = ctrl.window();
        assert_eq!(queued_cwnd, 250_000);
        assert!(
            queued_cwnd < clean_cwnd,
            "queue guard must shrink cwnd below clean path: {queued_cwnd} >= {clean_cwnd}"
        );

        // 场景 A：35 秒后（超过 30 秒刷新间隔），排队中短暂降到 130ms 会以 min_cwnd 进入 ProbeRTT。
        // 若探测结束前只 ACK 了探测前发出的包，必须保留旧的 min_rtt（50ms），并干净退出 ProbeRTT、进入重试冷却。
        let t_probe_a = t0 + Duration::from_secs(35);
        ctrl.on_ack_sample(
            t_probe_a,
            t_probe_a - Duration::from_millis(130),
            10_000,
            Duration::from_millis(130),
        );
        assert_eq!(ctrl.min_rtt, Some(Duration::from_millis(50)));
        assert_eq!(
            ctrl.window(),
            ctrl.min_cwnd(),
            "expired min_rtt must enter low-cwnd ProbeRTT"
        );
        // 探测截止（260ms）之后才到达的探测前包 ACK：sent < t_probe_a，忽略
        ctrl.on_ack_sample(
            t_probe_a + Duration::from_millis(300),
            t_probe_a - Duration::from_millis(50),
            10_000,
            Duration::from_millis(130),
        );
        assert_eq!(
            ctrl.min_rtt,
            Some(Duration::from_millis(50)),
            "pre-probe ACKs must not overwrite min_rtt"
        );
        assert!(
            ctrl.window() > ctrl.min_cwnd(),
            "ProbeRTT must exit after deadline"
        );

        // 5 秒重试冷却期内，ACK 不得提前重新进入 ProbeRTT。
        ctrl.on_ack_sample(
            t_probe_a + Duration::from_secs(2),
            t_probe_a + Duration::from_millis(1850),
            10_000,
            Duration::from_millis(150),
        );
        assert!(
            ctrl.probe_rtt_until.is_none(),
            "cooldown must prevent immediate ProbeRTT restart"
        );

        // 场景 B：5 秒重试冷却之后，ProbeRTT 用逐包的 `now - sent` RTT，
        // 而不是滞后的 `smoothed_rtt`（例如 smoothed_rtt 仍是 200ms，探测后的包实际 60ms 完成，
        // min_rtt 应采用 60ms，而不是 200ms）。
        let t_probe_b = t_probe_a + Duration::from_secs(6);
        ctrl.on_ack_sample(
            t_probe_b,
            t_probe_b - Duration::from_millis(200),
            10_000,
            Duration::from_millis(200),
        );
        assert_eq!(ctrl.window(), ctrl.min_cwnd());
        // 探测后的包在 t_probe_b + 50ms 发出，t_probe_b + 110ms 被 ACK（包 RTT = 60ms），
        // 即使 EWMA smoothed_rtt 仍滞后在 180ms。
        ctrl.on_ack_sample(
            t_probe_b + Duration::from_millis(110),
            t_probe_b + Duration::from_millis(50),
            10_000,
            Duration::from_millis(180),
        );
        // 探测在 t_probe_b + 450ms（>= 400ms）结束，再带一个探测后的包（70ms）。
        ctrl.on_ack_sample(
            t_probe_b + Duration::from_millis(450),
            t_probe_b + Duration::from_millis(380),
            10_000,
            Duration::from_millis(150),
        );
        assert_eq!(
            ctrl.min_rtt,
            Some(Duration::from_millis(60)),
            "ProbeRTT must adopt per-packet RTT rather than lagging smoothed_rtt"
        );
        assert!(ctrl.window() > ctrl.min_cwnd());

        // 100% 丢包黑洞：ack_rate 被夹到 MIN_ACK_RATE（不会变成 NaN，也不会无界放大）
        let t_loss = t_probe_b + Duration::from_secs(1);
        ctrl.slot_mut(t_loss).acked_bytes = 0;
        ctrl.slot_mut(t_loss).lost_bytes = 100_000;
        ctrl.refresh_cwnd(t_loss);
        assert!(ctrl.window() <= MAX_CWND_BYTES);
        assert!(ctrl.window() >= 1200 * MIN_CWND_PACKETS);
    }

    #[test]
    fn server_lane_pin_locks_udp_lane_to_bbr_and_enables_brutal_only_on_tcp_lane() {
        let t0 = Instant::now();
        let factory = Arc::new(ServerBrutalConfig::new(200));
        let build = |f: Arc<ServerBrutalConfig>| -> Box<LaneBrutalController> {
            f.build(t0, 1200)
                .into_any()
                .downcast::<LaneBrutalController>()
                .unwrap()
        };
        let udp_lane = build(factory.clone());
        let tcp_lane = build(factory);

        // 一开始未判定，走 BBR（握手 / 未认证的伪装阶段）。
        assert_eq!(udp_lane.current_mode(), ServerLaneCc::DefaultBbr);
        assert_eq!(udp_lane.window(), udp_lane.bbr.window());

        // UDP 车道的钉死在各个克隆之间共享（`conn.congestion_state()`），且不可逆。
        let udp_clone = udp_lane
            .clone_box()
            .into_any()
            .downcast::<LaneBrutalController>()
            .unwrap();
        udp_clone.pin_bbr();
        assert_eq!(udp_lane.current_mode(), ServerLaneCc::PinnedBbr);
        assert_eq!(udp_lane.enable_brutal(), ServerLaneCc::PinnedBbr);
        assert!(!udp_lane.uses_brutal());
        assert_eq!(udp_lane.window(), udp_lane.bbr.window());

        // 专用 TCP 车道在各个克隆上干净地切到 Brutal。
        let tcp_clone = tcp_lane
            .clone_box()
            .into_any()
            .downcast::<LaneBrutalController>()
            .unwrap();
        assert_eq!(tcp_clone.enable_brutal(), ServerLaneCc::TcpBrutal);
        assert_eq!(tcp_lane.current_mode(), ServerLaneCc::TcpBrutal);
        assert!(tcp_lane.uses_brutal());
        assert_eq!(tcp_lane.window(), tcp_lane.brutal.window());
    }

    #[test]
    fn queue_guard_trips_earlier_than_legacy_threshold() {
        let t0 = Instant::now();
        let mut ctrl = BrutalController::new(BrutalConfig::new(80).target_bps(), t0, 1200);
        let rtt = Duration::from_millis(50);
        ctrl.record_rtt_sample(t0, t0, rtt, rtt);
        // 90ms：低于 95ms 的保护阈值，不算排队。
        ctrl.smoothed_rtt = Duration::from_millis(90);
        assert!(!ctrl.is_queuing());
        // 110ms：旧保护阈值（140ms）仍会全速推；新阈值会开始排空。
        ctrl.smoothed_rtt = Duration::from_millis(110);
        assert!(ctrl.is_queuing());
    }

    #[test]
    fn brutal_persistent_congestion_holds_backoff_across_acks() {
        let t0 = Instant::now();
        let cfg = BrutalConfig::new(80);
        let mut ctrl = BrutalController::new(cfg.target_bps(), t0, 1200);
        let sample_rtt = Duration::from_millis(50);

        ctrl.on_ack_sample(t0, t0, 20_000, sample_rtt);
        let normal_cwnd = ctrl.window();
        assert!(normal_cwnd > ctrl.min_cwnd());

        // 触发持续拥塞：cwnd 降到 min_cwnd，紧接着的 ACK 也不会把它抬回去
        ctrl.on_congestion_event(t0 + Duration::from_millis(10), t0, true, 12_000);
        assert_eq!(ctrl.window(), ctrl.min_cwnd());

        ctrl.on_ack_sample(t0 + Duration::from_millis(50), t0, 20_000, sample_rtt);
        assert_eq!(
            ctrl.window(),
            ctrl.min_cwnd(),
            "backoff should hold across early ACKs"
        );

        // 回退窗口结束（超过 200ms）后，cwnd 恢复
        ctrl.on_ack_sample(
            t0 + Duration::from_millis(300),
            t0 + Duration::from_millis(250),
            20_000,
            sample_rtt,
        );
        assert!(ctrl.window() > ctrl.min_cwnd());
    }
}
