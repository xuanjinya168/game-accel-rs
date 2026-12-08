//! 操作系统宿主适配层：开机自启、系统代理、单实例锁、应用更新与 macOS 生命周期护栏。

pub(crate) mod autostart;
pub(crate) mod diagnostics;
#[cfg(any(target_os = "macos", test))]
pub(crate) mod macos_launch_guard;
#[cfg(target_os = "macos")]
pub(crate) mod macos_power;
pub(crate) mod single_instance;
pub(crate) mod sys_proxy;
pub(crate) mod updater;
