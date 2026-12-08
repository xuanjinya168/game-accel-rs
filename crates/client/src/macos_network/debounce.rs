//! macOS 特权网络助手 `wait_for_stop` 的纯状态机防抖计数。
//! 独立成无平台依赖模块，确保 Windows 与 macOS 都能直接跑单测。

/// 主网络服务或 TUN 路由归属异常必须连续出现这么多次（每次间隔 2 秒）才中止接管，
/// 避免 Wi-Fi 漫游、`configd` 刷新或 `/sbin/route` 瞬时抖动把健康会话拆掉。
pub(crate) const WATCH_CONFIRM_TICKS: u8 = 2;

#[derive(Debug, Default)]
pub(crate) struct StopWatchDebounce {
    service_mismatch_streak: u8,
    tun_route_lost_streak: u8,
}

impl StopWatchDebounce {
    /// 喂入一次 `primary_service()` 校验结果；达到连续确认上限时返回 `true`。
    pub(crate) fn observe_primary_service(&mut self, matches_expected: bool) -> bool {
        if matches_expected {
            self.service_mismatch_streak = 0;
            false
        } else {
            self.service_mismatch_streak = self.service_mismatch_streak.saturating_add(1);
            self.service_mismatch_streak >= WATCH_CONFIRM_TICKS
        }
    }

    /// 喂入一次 TUN 半默认路由归属校验结果；达到连续确认上限时返回 `true`。
    pub(crate) fn observe_tun_routes(&mut self, owns_all_prefixes: bool) -> bool {
        if owns_all_prefixes {
            self.tun_route_lost_streak = 0;
            false
        } else {
            self.tun_route_lost_streak = self.tun_route_lost_streak.saturating_add(1);
            self.tun_route_lost_streak >= WATCH_CONFIRM_TICKS
        }
    }

    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn service_mismatch_streak(&self) -> u8 {
        self.service_mismatch_streak
    }

    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn tun_route_lost_streak(&self) -> u8 {
        self.tun_route_lost_streak
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_primary_service_or_route_flap_is_absorbed() {
        let mut d = StopWatchDebounce::default();

        // 单次主网络服务抖动后恢复，不应中止接管且计数清零
        assert!(!d.observe_primary_service(false));
        assert_eq!(d.service_mismatch_streak(), 1);
        assert!(!d.observe_primary_service(true));
        assert_eq!(d.service_mismatch_streak(), 0);

        // 连续两次主网络服务变化才确认中止
        assert!(!d.observe_primary_service(false));
        assert!(d.observe_primary_service(false));
        assert_eq!(d.service_mismatch_streak(), WATCH_CONFIRM_TICKS);

        // TUN 路由归属检查同样吸收单次异常、连续两次才确认
        assert!(!d.observe_tun_routes(false));
        assert_eq!(d.tun_route_lost_streak(), 1);
        assert!(!d.observe_tun_routes(true));
        assert_eq!(d.tun_route_lost_streak(), 0);
        assert!(!d.observe_tun_routes(false));
        assert!(d.observe_tun_routes(false));
        assert_eq!(d.tun_route_lost_streak(), WATCH_CONFIRM_TICKS);
    }
}
