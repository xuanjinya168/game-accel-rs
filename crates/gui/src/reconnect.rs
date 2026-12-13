use std::time::{Duration, Instant};

/// 连续重连尝试之间的退避：0.5、2、4、8、16，然后 30 秒。
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// 连续失败这么多次就放弃（大约试了 4.5 分钟）。
const MAX_ATTEMPTS: u32 = 12;
/// 会话至少维持这么久就算稳定：下一次掉线从 500 毫秒重新开始。
const STABLE_AFTER: Duration = Duration::from_secs(30);

#[derive(Debug, Default)]
pub(crate) struct ReconnectPolicy {
    /// 最近一次已安排的尝试序号，从 1 开始；不在重连连续失败里时为 0。
    attempt: u32,
    next_at: Option<Instant>,
    recovery_started: Option<Instant>,
    recovery_attempts: u32,
    pub(crate) last_recovery: Option<(u32, Duration)>,
    connected_since: Option<Instant>,
}

impl ReconnectPolicy {
    fn backoff(attempt: u32) -> Duration {
        if attempt == 1 {
            return Duration::from_millis(500);
        }
        Duration::from_secs(1u64 << (attempt - 1).min(5)).min(MAX_BACKOFF)
    }

    /// 隧道起来了。失败计数要等这次会话证明稳定（见 `dropped`）才清掉，
    /// 这样来回抖的服务端不会被 1 秒一次地打。
    pub(crate) fn connected(&mut self, now: Instant) -> Option<(u32, Duration)> {
        self.next_at = None;
        self.connected_since = Some(now);
        let attempts = std::mem::take(&mut self.recovery_attempts);
        self.last_recovery = self
            .recovery_started
            .take()
            .map(|start| (attempts, now.saturating_duration_since(start)));
        self.last_recovery
    }

    /// 已建立的隧道掉了，或一次重连尝试失败了。
    /// 返回下一次尝试之前要等的时间；放弃时返回 `None`。
    pub(crate) fn dropped(&mut self, now: Instant) -> Option<Duration> {
        if self
            .connected_since
            .is_some_and(|t| now.duration_since(t) >= STABLE_AFTER)
        {
            self.attempt = 0;
        }
        self.connected_since = None;
        if self.attempt >= MAX_ATTEMPTS {
            self.next_at = None;
            return None;
        }
        self.recovery_started.get_or_insert(now);
        self.attempt += 1;
        let delay = Self::backoff(self.attempt);
        self.next_at = Some(now + delay);
        Some(delay)
    }

    /// 本地网络变了（网卡切换、新地址、从休眠唤醒）：忘掉失败连续计数，
    /// 立刻发起第 1 次尝试，并给回完整的尝试预算。
    pub(crate) fn network_changed(&mut self, now: Instant) {
        self.recovery_started.get_or_insert(now);
        self.attempt = 1;
        self.connected_since = None;
        self.next_at = Some(now);
    }

    pub(crate) fn reset(&mut self) {
        *self = Self::default();
    }

    pub(crate) fn in_progress(&self) -> bool {
        self.recovery_started.is_some()
    }

    /// 等待中或进行中的尝试序号，从 1 开始。
    pub(crate) fn attempt(&self) -> u32 {
        self.attempt
    }

    pub(crate) fn is_waiting(&self) -> bool {
        self.next_at.is_some()
    }

    /// 距离等待中的尝试触发还有多少秒（尝试已经在进行时为 0）。
    pub(crate) fn countdown(&self, now: Instant) -> u64 {
        self.next_at
            .map(|t| t.saturating_duration_since(now).as_millis().div_ceil(1000) as u64)
            .unwrap_or(0)
    }

    /// 退避已经过去时，取走这次等待中的尝试。
    pub(crate) fn take_due(&mut self, now: Instant) -> bool {
        match self.next_at {
            Some(t) if now >= t => {
                self.next_at = None;
                self.recovery_attempts = self.recovery_attempts.saturating_add(1);
                true
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(base: Instant, secs: u64) -> Instant {
        base + Duration::from_secs(secs)
    }

    #[test]
    fn recovery_timing_survives_network_change_and_resets_after_success() {
        let base = Instant::now();
        let mut p = ReconnectPolicy::default();
        assert_eq!(p.connected(base), None);
        p.dropped(base);
        assert!(p.take_due(base + Duration::from_millis(500)));
        p.dropped(at(base, 1));
        p.network_changed(at(base, 2));
        assert!(p.take_due(at(base, 2)));
        assert_eq!(p.connected(at(base, 3)), Some((2, Duration::from_secs(3))));
        assert!(!p.in_progress());
        p.dropped(at(base, 4));
        p.reset();
        assert_eq!(p.connected(at(base, 5)), None);
    }

    #[test]
    fn backoff_grows_then_caps() {
        let base = Instant::now();
        let mut p = ReconnectPolicy::default();
        p.connected(base);
        let mut delays = Vec::new();
        let mut now = base;
        for _ in 0..6 {
            let d = p.dropped(now).unwrap();
            delays.push(d);
            now += d;
        }
        assert_eq!(
            delays,
            vec![
                Duration::from_millis(500),
                Duration::from_secs(2),
                Duration::from_secs(4),
                Duration::from_secs(8),
                Duration::from_secs(16),
                Duration::from_secs(30),
            ]
        );
    }

    #[test]
    fn gives_up_after_max_attempts() {
        let base = Instant::now();
        let mut p = ReconnectPolicy::default();
        p.connected(base);
        let mut now = base;
        for _ in 0..MAX_ATTEMPTS {
            assert!(p.dropped(now).is_some());
            now += Duration::from_secs(60);
        }
        assert!(p.dropped(now).is_none());
        assert!(!p.is_waiting());
    }

    #[test]
    fn stable_session_resets_the_streak() {
        let base = Instant::now();
        let mut p = ReconnectPolicy::default();
        p.connected(base);
        for _ in 0..5 {
            p.dropped(at(base, 60)).unwrap();
        }
        // 活得够久的会话会清掉失败历史
        p.connected(at(base, 100));
        let d = p.dropped(at(base, 200)).unwrap();
        assert_eq!(
            d,
            Duration::from_millis(500),
            "streak must restart at 500ms"
        );
    }

    #[test]
    fn short_session_keeps_counting() {
        let base = Instant::now();
        let mut p = ReconnectPolicy::default();
        p.connected(base);
        p.dropped(at(base, 10)).unwrap();
        p.connected(at(base, 12));
        // 回来了，但在稳定窗口内又掉了
        let d = p.dropped(at(base, 20)).unwrap();
        assert_eq!(d, Duration::from_secs(2));
    }

    #[test]
    fn network_change_resets_backoff_and_fires_now() {
        let base = Instant::now();
        let mut p = ReconnectPolicy::default();
        p.connected(base);
        let mut now = base;
        for _ in 0..8 {
            now += p.dropped(now).unwrap();
        }
        assert_eq!(p.attempt(), 8);
        p.network_changed(now);
        assert_eq!(p.attempt(), 1);
        assert!(p.take_due(now), "must fire immediately");
        // 下一次失败从新的连续计数开始（2 秒），而不是旧的 30 秒上限。
        assert_eq!(p.dropped(now).unwrap(), Duration::from_secs(2));
    }

    #[test]
    fn due_and_countdown() {
        let base = Instant::now();
        let mut p = ReconnectPolicy::default();
        assert!(!p.in_progress());
        p.connected(base);
        assert!(!p.in_progress());
        assert!(p.dropped(base).is_some());
        assert!(p.in_progress() && p.is_waiting());
        assert!(!p.take_due(at(base, 0)));
        assert_eq!(p.countdown(at(base, 0)), 1);
        assert_eq!(p.countdown(base + Duration::from_millis(499)), 1);
        assert_eq!(p.countdown(at(base, 1)), 0);
        assert!(p.take_due(at(base, 1)));
        assert!(!p.is_waiting());
        assert!(
            p.in_progress(),
            "attempt in flight is still part of the streak"
        );
        p.reset();
        assert!(!p.in_progress());
    }
}
