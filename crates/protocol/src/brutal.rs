//! Loss-tolerant, queue-guarded Brutal congestion controller for `quinn` (`ControllerFactory`).
//!
//! Designed specifically for the bulk TCP QUIC lane on high-RTT / policy-loss cross-border links:
//! - Maintains a 5-second sliding ACK/loss window to compensate for non-congestive policy packet loss
//!   without collapsing throughput like standard BBR/CUBIC.
//! - Uses a configured **target rate** (`target_mbps`, clamped to `1..=1000` Mbps) and a 2.5x
//!   loss-compensation ceiling (`MIN_ACK_RATE = 0.40`). Note: `quinn`'s `Controller` controls `cwnd`
//!   (with 1.5x BDP headroom on clean paths for ACK aggregation), not a strict hard packet pacer.
//! - Includes a **queue-protection guard**: when smoothed RTT rises above recent `min_rtt` by
//!   more than `min_rtt * 0.5 + 20ms` (i.e. `rtt > min_rtt * 1.5 + 20ms`, indicating real
//!   bottleneck queuing rather than random loss; was the looser `min_rtt * 2 + 40ms`),
//!   computes `cwnd` against `min_rtt` at `0.5x` target rate (1.0x BDP) so `cwnd` genuinely shrinks
//!   to drain the queue and protect co-resident game UDP latency. While queuing is active, `min_rtt`
//!   is never overwritten upward by the 30s refresh timer.
//! - Holds minimum `cwnd` briefly across a persistent-congestion backoff window so a single ACK
//!   cannot immediately undo persistent-congestion recovery.

use quinn::congestion::{Controller, ControllerFactory};
use quinn_proto::RttEstimator;
use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

const WINDOW_SLOTS: usize = 5;
const MIN_ACK_RATE: f64 = 0.40; // Caps loss compensation at 1 / 0.40 = 2.5x target rate
const MIN_CWND_PACKETS: u64 = 10;
const MAX_CWND_BYTES: u64 = 32 * 1024 * 1024;
const MIN_RTT_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
/// Queue guard trips once `smoothed_rtt > min_rtt * (1 + QUEUE_RTT_REL_MARGIN) + QUEUE_RTT_ABS_MARGIN`.
/// e.g. 50ms path: 95ms (was 140ms); 200ms path: 320ms (was 440ms). Converges earlier so a
/// co-routed game flow sees far less standing queue from the bulk lane.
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

/// Factory for creating per-connection Brutal congestion controllers.
#[derive(Debug, Clone)]
pub struct BrutalConfig {
    target_bps: u64,
}

impl BrutalConfig {
    /// Create a Brutal config targeting `mbps` megabits/sec (clamped to `1..=1000` Mbps).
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

/// Effective server-side congestion-control assignment for a QUIC connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerLaneCc {
    /// Listener uses plain BBR (`--brutal-mbps == 0`), or the connection has not authenticated yet.
    DefaultBbr,
    /// Irreversibly pinned to BBR because this QUIC connection advertises datagrams (carries
    /// game UDP as well as proxied HTTP/3-over-UDP downloads, so traffic rate must never promote
    /// it onto Brutal).
    PinnedBbr,
    /// Dedicated authenticated TCP-stream-only lane (`max_datagram_size == None`): uses Brutal.
    TcpBrutal,
}

/// Server-side lane-isolating Brutal factory:
/// - Every connection starts on BBR (`LANE_UNDECIDED_BBR`) during handshake / masquerade.
/// - After authentication, [`configure_server_conn_cc`] inspects negotiated QUIC datagram support:
///   - `conn.max_datagram_size().is_some()` (the UDP lane shared by game UDP and proxied HTTP/3
///     downloads) is **irreversibly pinned to BBR** (`LANE_PINNED_BBR`), so concurrent HTTP/3
///     downloads can never switch the UDP lane onto Brutal.
///   - `conn.max_datagram_size().is_none()` (the dedicated TCP lane) switches to Brutal
///     (`LANE_TCP_BRUTAL`).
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

/// Identify a newly authenticated server QUIC connection's lane role and lock its congestion
/// controller accordingly (`PinnedBbr` for any datagram-capable UDP lane; `TcpBrutal` only for a
/// dedicated datagram-disabled TCP lane).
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

/// Query the live congestion-control mode of a server QUIC connection.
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

        // If a bounded low-cwnd ProbeRTT window is active, only accept per-packet RTT samples
        // from packets sent AFTER the probe began (when cwnd was already clamped to min_cwnd),
        // avoiding pre-probe EWMA lag in `smoothed_rtt`.
        // If the probe window expires without any qualified sample, keep the old min_rtt,
        // exit ProbeRTT, and retry after a short cooldown.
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
                // Once min_rtt expires (> 30s without a lower sample), start a bounded low-cwnd
                // ProbeRTT window (at least 2x smoothed_rtt, clamped to 200ms..1s, so packets
                // sent under min_cwnd have time to complete a round trip).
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
            // Drain the queue: throttle against propagation min_rtt (not inflated queuing RTT)
            // with 1.0x BDP so cwnd genuinely drops below the clean-path window.
            ((target_bps as f64) * QUEUE_THROTTLE_FACTOR, min_rtt, 1.0)
        } else {
            // 1.5x BDP keeps the pipe full under QUIC ACK aggregation while bounding queue depth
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
            // Persistent congestion (multiple PTOs): hold minimum safe cwnd for ~2 RTTs
            // (clamped to 200ms..1s) so the next ACK cannot immediately undo backoff.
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
        // 80 Mbps = 10 MB/s
        let cfg = BrutalConfig::new(80);
        assert_eq!(cfg.target_bps(), 10_000_000);
        let mut ctrl = BrutalController::new(cfg.target_bps(), t0, 1200);
        let init_win = ctrl.initial_window();
        ctrl.record_rtt_sample(t0, t0, Duration::from_millis(50), Duration::from_millis(50));

        // Clean path: 10 MB/s * 0.05s * 1.5 = 750_000 bytes
        ctrl.slot_mut(t0).acked_bytes = 100_000;
        ctrl.refresh_cwnd(t0);
        let clean_cwnd = ctrl.window();
        assert_eq!(clean_cwnd, 750_000);
        assert_eq!(ctrl.initial_window(), init_win);

        // 20% non-congestive loss (RTT still 50ms): ack_rate = 0.8 -> cwnd rises by 1.25x
        ctrl.slot_mut(t0).lost_bytes = 25_000;
        ctrl.refresh_cwnd(t0);
        let loss_cwnd = ctrl.window();
        assert!(
            loss_cwnd > clean_cwnd,
            "expected loss compensation: {loss_cwnd} <= {clean_cwnd}"
        );

        // Persistent bottleneck queuing (RTT jumps from 50ms -> 200ms > 50*1.5 + 20 = 95ms):
        // queue guard uses min_rtt (50ms) * 0.5x * 1.0 BDP = 250_000 bytes, genuinely < clean_cwnd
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

        // Scenario A: After 35s (> 30s refresh interval), a transient dip to 130ms under queuing
        // enters ProbeRTT at min_cwnd. If ONLY pre-probe packets are ACKed before probe expires,
        // old min_rtt (50ms) MUST be preserved and ProbeRTT exits cleanly with retry cooldown.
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
        // Pre-probe packet ACK arrives after probe deadline (260ms): sent < t_probe_a -> ignored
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

        // During the 5s retry cooldown, ACKs must NOT prematurely restart ProbeRTT.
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

        // Scenario B: After the 5s retry cooldown, ProbeRTT uses per-packet `now - sent` RTT
        // rather than lagging `smoothed_rtt` (e.g. smoothed_rtt still 200ms while post-probe
        // packet actually completed in 60ms -> min_rtt adopts 60ms, not 200ms).
        let t_probe_b = t_probe_a + Duration::from_secs(6);
        ctrl.on_ack_sample(
            t_probe_b,
            t_probe_b - Duration::from_millis(200),
            10_000,
            Duration::from_millis(200),
        );
        assert_eq!(ctrl.window(), ctrl.min_cwnd());
        // Post-probe packet sent at t_probe_b + 50ms, ACKed at t_probe_b + 110ms (packet RTT = 60ms)
        // even though EWMA smoothed_rtt is still lagging at 180ms.
        ctrl.on_ack_sample(
            t_probe_b + Duration::from_millis(110),
            t_probe_b + Duration::from_millis(50),
            10_000,
            Duration::from_millis(180),
        );
        // Probe completes at t_probe_b + 450ms (>= 400ms) with another post-probe packet (70ms).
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

        // 100% loss blackout: ack_rate clamped to MIN_ACK_RATE (never NaN / unbounded)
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

        // Starts undecided on BBR (handshake / unauthenticated masquerade).
        assert_eq!(udp_lane.current_mode(), ServerLaneCc::DefaultBbr);
        assert_eq!(udp_lane.window(), udp_lane.bbr.window());

        // Pinning the UDP lane is shared across clones (`conn.congestion_state()`) and irreversible.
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

        // Dedicated TCP lane switches cleanly to Brutal across clones.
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
        // 90ms: below the 95ms guard -> not queuing.
        ctrl.smoothed_rtt = Duration::from_millis(90);
        assert!(!ctrl.is_queuing());
        // 110ms: legacy guard (140ms) would still push full rate; new guard drains.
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

        // Trigger persistent congestion: cwnd drops to min_cwnd and stays there on immediate ACKs
        ctrl.on_congestion_event(t0 + Duration::from_millis(10), t0, true, 12_000);
        assert_eq!(ctrl.window(), ctrl.min_cwnd());

        ctrl.on_ack_sample(t0 + Duration::from_millis(50), t0, 20_000, sample_rtt);
        assert_eq!(
            ctrl.window(),
            ctrl.min_cwnd(),
            "backoff should hold across early ACKs"
        );

        // After backoff window expires (> 200ms), cwnd recovers
        ctrl.on_ack_sample(
            t0 + Duration::from_millis(300),
            t0 + Duration::from_millis(250),
            20_000,
            sample_rtt,
        );
        assert!(ctrl.window() > ctrl.min_cwnd());
    }
}
