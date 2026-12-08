//! macOS 活动令牌守卫：在隧道连接中或已连接期间通过 `NSProcessInfo` 抑制 App Nap 与定时器合并，
//! 断开后自动释放，避免待机额外耗电。

use objc2::rc::Retained;
use objc2::runtime::ProtocolObject;
use objc2_foundation::{NSActivityOptions, NSObjectProtocol, NSProcessInfo, NSString};

pub(crate) struct AppNapGuard {
    activity: Retained<ProtocolObject<dyn NSObjectProtocol>>,
}

impl AppNapGuard {
    pub(crate) fn acquire(reason: &str) -> Self {
        let info = NSProcessInfo::processInfo();
        let options = NSActivityOptions::UserInitiatedAllowingIdleSystemSleep
            | NSActivityOptions::LatencyCritical;
        let reason_ns = NSString::from_str(reason);
        let activity = info.beginActivityWithOptions_reason(options, &reason_ns);
        crate::logger::log_line("DEBUG", &format!("macOS 防休眠活动令牌已获取 ({reason})"));
        Self { activity }
    }
}

impl Drop for AppNapGuard {
    fn drop(&mut self) {
        let info = NSProcessInfo::processInfo();
        // SAFETY: `self.activity` 是由本进程 `beginActivityWithOptions_reason` 返回的有效活动令牌。
        unsafe {
            info.endActivity(&self.activity);
        }
        crate::logger::log_line("DEBUG", "macOS 防休眠活动令牌已释放");
    }
}
