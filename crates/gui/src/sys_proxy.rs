#[cfg(target_os = "windows")]
use anyhow::Context;
use anyhow::Result;
#[cfg(target_os = "windows")]
use std::process::Command;
#[cfg(target_os = "windows")]
use std::sync::{Arc, Condvar, LazyLock, Mutex};
#[cfg(target_os = "windows")]
use std::thread::JoinHandle;
#[cfg(target_os = "windows")]
use std::time::Duration;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(target_os = "windows")]
const REG_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
/// Local/LAN destinations the OS should never send to the proxy. Covers all of
/// 172.16.0.0/12 (172.16–172.31), not just 172.16.x.x.
#[cfg(target_os = "windows")]
const BYPASS_LIST: &str = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;169.254.*;<local>";

#[cfg(any(target_os = "windows", test))]
fn normalize_windows_proxy_addr(proxy_addr: &str) -> String {
    let trimmed = proxy_addr.trim();
    if let Some(port) = trimmed.strip_prefix("0.0.0.0:") {
        format!("127.0.0.1:{port}")
    } else if let Some(port) = trimmed.strip_prefix("[::]:") {
        format!("[::1]:{port}")
    } else {
        trimmed.to_string()
    }
}

#[cfg(target_os = "windows")]
#[derive(Debug, Clone)]
struct PrevSysProxy {
    enabled: bool,
    server: Option<String>,
    override_list: Option<String>,
}

#[cfg(target_os = "windows")]
struct ActiveGuard {
    stop: Arc<(Mutex<bool>, Condvar)>,
    handle: JoinHandle<()>,
}

#[cfg(target_os = "windows")]
static SAVED_PROXY: LazyLock<Mutex<Option<PrevSysProxy>>> = LazyLock::new(|| Mutex::new(None));

/// Serializes all Windows proxy reads/writes with the guard thread so `disable_system_proxy`
/// can drain the guard before restoring the user's original settings.
#[cfg(target_os = "windows")]
static PROXY_IO_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

#[cfg(target_os = "windows")]
static ACTIVE_GUARD: LazyLock<Mutex<Option<ActiveGuard>>> = LazyLock::new(|| Mutex::new(None));

#[cfg(target_os = "windows")]
fn notify_wininet_proxy_changed() {
    #[link(name = "wininet")]
    unsafe extern "system" {
        fn InternetSetOptionW(
            h_internet: isize,
            dw_option: u32,
            lp_buffer: *const std::ffi::c_void,
            dw_buffer_length: u32,
        ) -> i32;
    }
    const INTERNET_OPTION_REFRESH: u32 = 37;
    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
    unsafe {
        let _ = InternetSetOptionW(0, INTERNET_OPTION_SETTINGS_CHANGED, std::ptr::null(), 0);
        let _ = InternetSetOptionW(0, INTERNET_OPTION_REFRESH, std::ptr::null(), 0);
    }
}

#[cfg(target_os = "windows")]
fn run_reg(args: &[&str]) -> Result<()> {
    let status = Command::new("reg")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .context("failed to invoke reg.exe")?;
    if !status.success() {
        anyhow::bail!("reg.exe exited with {}", status);
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn query_reg_value(value_name: &str) -> Option<String> {
    let out = Command::new("reg")
        .args(["query", REG_KEY, "/v", value_name])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with(value_name) {
            let mut parts = trimmed.splitn(3, char::is_whitespace);
            let _name = parts.next()?;
            let rest = parts.next()?.trim_start();
            // Skip REG_SZ / REG_DWORD token
            let val = if let Some(after_type) = rest.split_once(char::is_whitespace) {
                after_type.1.trim()
            } else {
                parts.next()?.trim()
            };
            return Some(val.to_string());
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn snapshot_current_proxy() -> PrevSysProxy {
    let enabled = query_reg_value("ProxyEnable")
        .map(|v| v == "0x1" || v == "1")
        .unwrap_or(false);
    let server = query_reg_value("ProxyServer").filter(|s| !s.is_empty());
    let override_list = query_reg_value("ProxyOverride").filter(|s| !s.is_empty());
    PrevSysProxy {
        enabled,
        server,
        override_list,
    }
}

#[cfg(target_os = "windows")]
fn write_proxy_values(proxy_addr: &str) -> Result<()> {
    run_reg(&[
        "add",
        REG_KEY,
        "/v",
        "ProxyServer",
        "/t",
        "REG_SZ",
        "/d",
        proxy_addr,
        "/f",
    ])?;
    run_reg(&[
        "add",
        REG_KEY,
        "/v",
        "ProxyOverride",
        "/t",
        "REG_SZ",
        "/d",
        BYPASS_LIST,
        "/f",
    ])?;
    run_reg(&[
        "add",
        REG_KEY,
        "/v",
        "ProxyEnable",
        "/t",
        "REG_DWORD",
        "/d",
        "1",
        "/f",
    ])?;
    notify_wininet_proxy_changed();
    Ok(())
}

#[cfg(target_os = "windows")]
fn stop_guard_and_drain() {
    let guard = ACTIVE_GUARD.lock().ok().and_then(|mut g| g.take());
    if let Some(ActiveGuard { stop, handle }) = guard {
        if let Ok(mut stopped) = stop.0.lock() {
            *stopped = true;
            stop.1.notify_all();
        }
        let _ = handle.join();
    }
}

#[cfg(target_os = "windows")]
fn start_guard(target_addr: String) {
    stop_guard_and_drain();
    let stop = Arc::new((Mutex::new(false), Condvar::new()));
    let stop_worker = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        const GUARD_INTERVAL: Duration = Duration::from_secs(10);
        let (lock, cvar) = &*stop_worker;
        let mut stopped = lock.lock().unwrap_or_else(|e| e.into_inner());
        while !*stopped {
            let (next, _) = cvar
                .wait_timeout(stopped, GUARD_INTERVAL)
                .unwrap_or_else(|e| e.into_inner());
            stopped = next;
            if *stopped {
                break;
            }
            drop(stopped);
            if let Ok(_io) = PROXY_IO_LOCK.lock() {
                // Re-check stop flag under the I/O lock before touching the registry.
                if *lock.lock().unwrap_or_else(|e| e.into_inner()) {
                    return;
                }
                let current = snapshot_current_proxy();
                if !current.enabled || current.server.as_deref() != Some(target_addr.as_str()) {
                    let _ = write_proxy_values(&target_addr);
                }
            }
            stopped = lock.lock().unwrap_or_else(|e| e.into_inner());
        }
    });
    if let Ok(mut slot) = ACTIVE_GUARD.lock() {
        *slot = Some(ActiveGuard { stop, handle });
    }
}

/// Hot-toggle the Windows system-proxy guard while a SystemProxy session is already active.
pub fn set_proxy_guard(proxy_addr: &str, enabled: bool) {
    #[cfg(target_os = "windows")]
    {
        if enabled {
            start_guard(normalize_windows_proxy_addr(proxy_addr));
        } else {
            stop_guard_and_drain();
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (proxy_addr, enabled);
    }
}

/// Enable Windows system proxy pointing to our mixed (HTTP + SOCKS5) port.
/// Saves the pre-existing user proxy settings once so `disable_system_proxy` restores them.
pub fn enable_system_proxy(proxy_addr: &str, guard: bool) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        let target = normalize_windows_proxy_addr(proxy_addr);
        stop_guard_and_drain();
        {
            let _io = PROXY_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            if let Ok(mut saved) = SAVED_PROXY.lock()
                && saved.is_none()
            {
                *saved = Some(snapshot_current_proxy());
            }
            write_proxy_values(&target)?;
        }
        if guard {
            start_guard(target);
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (proxy_addr, guard);
    }
    Ok(())
}

/// Restore the pre-existing Windows system proxy (or disable it if none was active before).
pub fn disable_system_proxy() -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        // Always drain the guard before restoring so a late guard tick cannot re-enable proxy.
        stop_guard_and_drain();
        let _io = PROXY_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev = SAVED_PROXY.lock().ok().and_then(|mut g| g.take());
        if let Some(p) = prev {
            if let Some(srv) = &p.server {
                let _ = run_reg(&[
                    "add",
                    REG_KEY,
                    "/v",
                    "ProxyServer",
                    "/t",
                    "REG_SZ",
                    "/d",
                    srv,
                    "/f",
                ]);
            } else {
                let _ = run_reg(&["delete", REG_KEY, "/v", "ProxyServer", "/f"]);
            }
            if let Some(ov) = &p.override_list {
                let _ = run_reg(&[
                    "add",
                    REG_KEY,
                    "/v",
                    "ProxyOverride",
                    "/t",
                    "REG_SZ",
                    "/d",
                    ov,
                    "/f",
                ]);
            } else {
                let _ = run_reg(&["delete", REG_KEY, "/v", "ProxyOverride", "/f"]);
            }
            let en = if p.enabled { "1" } else { "0" };
            run_reg(&[
                "add",
                REG_KEY,
                "/v",
                "ProxyEnable",
                "/t",
                "REG_DWORD",
                "/d",
                en,
                "/f",
            ])?;
        } else {
            run_reg(&[
                "add",
                REG_KEY,
                "/v",
                "ProxyEnable",
                "/t",
                "REG_DWORD",
                "/d",
                "0",
                "/f",
            ])?;
        }
        notify_wininet_proxy_changed();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::normalize_windows_proxy_addr;

    #[test]
    fn normalizes_wildcard_windows_proxy_addresses() {
        assert_eq!(
            normalize_windows_proxy_addr("127.0.0.1:1080"),
            "127.0.0.1:1080"
        );
        assert_eq!(
            normalize_windows_proxy_addr("0.0.0.0:1080"),
            "127.0.0.1:1080"
        );
        assert_eq!(normalize_windows_proxy_addr("[::]:1080"), "[::1]:1080");
    }
}
