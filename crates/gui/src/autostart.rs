//! 跨平台的登录自动启动管理。
//! - **Windows**：登记一个 Windows 任务计划程序的登录任务（以管理员运行时 `RunLevel=HighestAvailable`，
//!   这样 TUN 用户启动不用 UAC 提示；普通权限用 `LeastPrivilege`，任务计划程序拒绝时
//!   退回 `HKCU\...\Run`）。
//! - **macOS**：在 `~/Library/LaunchAgents/local.game-accel.gui.plist` 写或删一份按用户的
//!   `LaunchAgent` plist（不需要管理员密码）。

#[cfg(any(target_os = "macos", target_os = "windows"))]
use anyhow::Context;
use anyhow::Result;
#[cfg(any(target_os = "windows", test))]
use std::path::Path;
#[cfg(target_os = "macos")]
use std::path::PathBuf;

pub(crate) const AUTOSTART_ARG: &str = "--autostart";

#[cfg(any(target_os = "macos", test))]
const MACOS_AGENT_LABEL: &str = "local.game-accel.gui";

#[cfg(target_os = "windows")]
const WIN_TASK_USER: &str = "GameAccel";
#[cfg(target_os = "windows")]
const WIN_TASK_ADMIN: &str = "GameAccel (Admin)";

#[cfg(any(target_os = "macos", target_os = "windows", test))]
fn escape_xml_text(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            other => escaped.push(other),
        }
    }
    escaped
}

#[cfg(any(target_os = "windows", test))]
fn strip_windows_verbatim_prefix(path: &Path) -> String {
    let raw = path.to_string_lossy();
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.into_owned()
    }
}

#[cfg(any(target_os = "windows", test))]
fn format_windows_run_command(exe: &Path, arg: &str) -> String {
    let clean = strip_windows_verbatim_prefix(exe);
    format!("\"{clean}\" {arg}")
}

#[cfg(any(target_os = "windows", test))]
fn build_windows_task_xml(exe: &Path, arg: &str, elevated: bool) -> String {
    let exe_escaped = escape_xml_text(&strip_windows_verbatim_prefix(exe));
    let arg_escaped = escape_xml_text(arg);
    let run_level = if elevated {
        "HighestAvailable"
    } else {
        "LeastPrivilege"
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>{run_level}</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>false</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{exe_escaped}</Command>
      <Arguments>{arg_escaped}</Arguments>
    </Exec>
  </Actions>
</Task>
"#
    )
}

#[cfg(any(target_os = "macos", test))]
fn render_macos_launch_agent_plist(executable: &str) -> String {
    let escaped_exe = escape_xml_text(executable);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{MACOS_AGENT_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{escaped_exe}</string>
        <string>{AUTOSTART_ARG}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <false/>
</dict>
</plist>
"#
    )
}

/// 为当前用户打开或关掉登录自动启动。
/// 成功时返回一句简短的、给人看的说明（例如在 Windows 上配成管理员时，表示启动不用 UAC）。
pub(crate) fn set_auto_launch(enabled: bool, is_admin: bool) -> Result<&'static str> {
    #[cfg(target_os = "windows")]
    {
        windows_impl::set_auto_launch(enabled, is_admin)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = is_admin;
        macos_impl::set_auto_launch(enabled)
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = (enabled, is_admin);
        anyhow::bail!("当前平台暂不支持自动配置开机自启")
    }
}

/// 探测操作系统里当前是否登记了登录自动启动。
pub(crate) fn is_auto_launch_registered() -> bool {
    #[cfg(target_os = "windows")]
    {
        windows_impl::is_registered()
    }
    #[cfg(target_os = "macos")]
    {
        macos_impl::is_registered()
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        false
    }
}

#[cfg(target_os = "macos")]
mod macos_impl {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn plist_path() -> Result<PathBuf> {
        let home = std::env::var_os("HOME").context("无法获取当前用户主目录")?;
        Ok(PathBuf::from(home)
            .join("Library/LaunchAgents")
            .join(format!("{MACOS_AGENT_LABEL}.plist")))
    }

    pub(super) fn is_registered() -> bool {
        let registered = plist_path().is_ok_and(|p| p.is_file());
        crate::logger::log_line("DEBUG", &format!("macOS 开机自启：已注册={registered}"));
        registered
    }

    pub(super) fn set_auto_launch(enabled: bool) -> Result<&'static str> {
        let path = plist_path()?;
        crate::logger::log_line(
            "INFO",
            &format!("macOS 开机自启：enabled={enabled} plist={}", path.display()),
        );
        if !enabled {
            match std::fs::remove_file(&path) {
                Ok(()) => crate::logger::log_line("INFO", "macOS 开机自启：已移除 LaunchAgent"),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    crate::logger::log_line("DEBUG", "macOS 开机自启：LaunchAgent 本就不存在");
                }
                Err(e) => {
                    crate::logger::log_line(
                        "ERROR",
                        &format!("macOS 开机自启：移除 LaunchAgent 失败: {e}"),
                    );
                    return Err(e).context("移除 macOS 登录启动项失败");
                }
            }
            return Ok("已关闭开机自动启动");
        }

        let exe = std::env::current_exe().context("无法获取当前程序路径")?;
        let exe_str = exe.to_str().context("程序路径不是有效的 UTF-8")?;
        let plist = render_macos_launch_agent_plist(exe_str);
        crate::logger::log_line(
            "DEBUG",
            &format!("macOS 开机自启：可执行文件 {}", exe.display()),
        );

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).context("创建 ~/Library/LaunchAgents 目录失败")?;
        }
        let tmp = path.with_extension("plist.tmp");
        std::fs::write(&tmp, plist.as_bytes()).context("写入 macOS 登录启动配置失败")?;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644));
        std::fs::rename(&tmp, &path).context("保存 macOS 登录启动配置失败")?;
        crate::logger::log_line("INFO", "macOS 开机自启：LaunchAgent 已写入");
        Ok("已开启开机自动启动（LaunchAgent）")
    }
}

#[cfg(target_os = "windows")]
mod windows_impl {
    use super::*;
    use anyhow::bail;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const RUN_VALUE: &str = "GameAccel";

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn run_schtasks(args: &[&str]) -> std::io::Result<std::process::Output> {
        Command::new("schtasks.exe")
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
    }

    fn task_exists(name: &str) -> bool {
        run_schtasks(&["/Query", "/TN", name]).is_ok_and(|o| o.status.success())
    }

    fn delete_task_if_exists(name: &str) -> Result<()> {
        if !task_exists(name) {
            return Ok(());
        }
        let out = run_schtasks(&["/Delete", "/TN", name, "/F"])
            .with_context(|| format!("调用 schtasks 删除任务「{name}」失败"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!("删除计划任务「{name}」失败：{}", err.trim());
        }
        Ok(())
    }

    fn create_task_from_xml(name: &str, xml: &str) -> Result<()> {
        let tmp_path =
            std::env::temp_dir().join(format!("gameaccel-autostart-{}.xml", std::process::id()));
        // Windows 任务计划程序的 XML 在声明 encoding="UTF-16" 时期望带 BOM 的 UTF-16LE。
        let mut utf16_bytes = Vec::with_capacity(2 + xml.len() * 2);
        utf16_bytes.extend_from_slice(&[0xFF, 0xFE]);
        for unit in xml.encode_utf16() {
            utf16_bytes.extend_from_slice(&unit.to_le_bytes());
        }
        std::fs::write(&tmp_path, &utf16_bytes).context("写入计划任务临时 XML 失败")?;

        let tmp_str = tmp_path.to_string_lossy().into_owned();
        let out = run_schtasks(&["/Create", "/TN", name, "/XML", &tmp_str, "/F"]);
        let _ = std::fs::remove_file(&tmp_path);

        let out = out.with_context(|| format!("调用 schtasks 创建任务「{name}」失败"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let detail = if !err.trim().is_empty() {
                err.trim()
            } else {
                stdout.trim()
            };
            bail!("注册计划任务「{name}」失败：{detail}");
        }
        Ok(())
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegCreateKeyExW(
            hkey: isize,
            subkey: *const u16,
            reserved: u32,
            class: *const u16,
            options: u32,
            sam: u32,
            security: *const std::ffi::c_void,
            result: *mut isize,
            disposition: *mut u32,
        ) -> i32;
        fn RegOpenKeyExW(
            hkey: isize,
            subkey: *const u16,
            options: u32,
            sam: u32,
            result: *mut isize,
        ) -> i32;
        fn RegSetValueExW(
            hkey: isize,
            value_name: *const u16,
            reserved: u32,
            value_type: u32,
            data: *const u8,
            cb_data: u32,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: isize,
            value_name: *const u16,
            reserved: *const u32,
            value_type: *mut u32,
            data: *mut u8,
            cb_data: *mut u32,
        ) -> i32;
        fn RegDeleteValueW(hkey: isize, value_name: *const u16) -> i32;
        fn RegCloseKey(hkey: isize) -> i32;
    }

    const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as isize;
    const KEY_QUERY_VALUE: u32 = 0x0001;
    const KEY_SET_VALUE: u32 = 0x0002;
    const REG_SZ: u32 = 1;
    const ERROR_SUCCESS: i32 = 0;
    const ERROR_FILE_NOT_FOUND: i32 = 2;

    fn has_hkcu_run_entry() -> bool {
        let subkey = to_wide(RUN_SUBKEY);
        let value = to_wide(RUN_VALUE);
        unsafe {
            let mut hkey: isize = 0;
            if RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                KEY_QUERY_VALUE,
                &mut hkey,
            ) != ERROR_SUCCESS
            {
                return false;
            }
            let mut size: u32 = 0;
            let rc = RegQueryValueExW(
                hkey,
                value.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut size,
            );
            RegCloseKey(hkey);
            rc == ERROR_SUCCESS && size > 0
        }
    }

    fn write_hkcu_run_entry(command: &str) -> Result<()> {
        let subkey = to_wide(RUN_SUBKEY);
        let value = to_wide(RUN_VALUE);
        let data = to_wide(command);
        unsafe {
            let mut hkey: isize = 0;
            let rc = RegCreateKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                std::ptr::null(),
                0,
                KEY_SET_VALUE,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            );
            if rc != ERROR_SUCCESS {
                bail!("打开注册表 Run 键失败（错误码 {rc}）");
            }
            let byte_len = (data.len() * std::mem::size_of::<u16>()) as u32;
            let set_rc = RegSetValueExW(
                hkey,
                value.as_ptr(),
                0,
                REG_SZ,
                data.as_ptr().cast::<u8>(),
                byte_len,
            );
            RegCloseKey(hkey);
            if set_rc != ERROR_SUCCESS {
                bail!("写入注册表开机启动项失败（错误码 {set_rc}）");
            }
        }
        Ok(())
    }

    fn remove_hkcu_run_entry() -> Result<()> {
        let subkey = to_wide(RUN_SUBKEY);
        let value = to_wide(RUN_VALUE);
        unsafe {
            let mut hkey: isize = 0;
            let rc = RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                KEY_SET_VALUE,
                &mut hkey,
            );
            if rc == ERROR_FILE_NOT_FOUND {
                return Ok(());
            }
            if rc != ERROR_SUCCESS {
                bail!("打开注册表 Run 键失败（错误码 {rc}）");
            }
            let del_rc = RegDeleteValueW(hkey, value.as_ptr());
            RegCloseKey(hkey);
            if del_rc != ERROR_SUCCESS && del_rc != ERROR_FILE_NOT_FOUND {
                bail!("删除注册表开机启动项失败（错误码 {del_rc}）");
            }
        }
        Ok(())
    }

    pub(super) fn is_registered() -> bool {
        task_exists(WIN_TASK_ADMIN) || task_exists(WIN_TASK_USER) || has_hkcu_run_entry()
    }

    pub(super) fn set_auto_launch(enabled: bool, is_admin: bool) -> Result<&'static str> {
        let admin_exists = task_exists(WIN_TASK_ADMIN);
        if !is_admin && admin_exists {
            bail!("已存在管理员免 UAC 自启任务，请先以管理员身份运行再修改");
        }

        if !enabled {
            if is_admin {
                delete_task_if_exists(WIN_TASK_ADMIN)?;
            }
            delete_task_if_exists(WIN_TASK_USER)?;
            remove_hkcu_run_entry()?;
            return Ok("已关闭开机自动启动");
        }

        let exe = std::env::current_exe().context("无法获取当前程序路径")?;
        if is_admin {
            let xml = build_windows_task_xml(&exe, AUTOSTART_ARG, true);
            create_task_from_xml(WIN_TASK_ADMIN, &xml)?;
            let _ = delete_task_if_exists(WIN_TASK_USER);
            let _ = remove_hkcu_run_entry();
            return Ok("已开启开机自启（管理员免 UAC 任务）");
        }

        let xml = build_windows_task_xml(&exe, AUTOSTART_ARG, false);
        if create_task_from_xml(WIN_TASK_USER, &xml).is_ok() {
            let _ = remove_hkcu_run_entry();
            return Ok("已开启开机自动启动");
        }

        // 任务计划程序限制标准用户时，退回按用户的 Run 键。
        let cmd = format_windows_run_command(&exe, AUTOSTART_ARG);
        write_hkcu_run_entry(&cmd)?;
        Ok("已开启开机自动启动（当前用户注册表）")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_task_xml_sets_run_level_and_escapes_special_chars() {
        let exe = Path::new(r"\\?\C:\Program Files\Game & <Accel>\game-accel.exe");
        let admin_xml = build_windows_task_xml(exe, AUTOSTART_ARG, true);
        assert!(admin_xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(admin_xml.contains(
            "<Command>C:\\Program Files\\Game &amp; &lt;Accel&gt;\\game-accel.exe</Command>"
        ));
        assert!(admin_xml.contains("<Arguments>--autostart</Arguments>"));
        assert!(!admin_xml.contains(r"\\?\"));

        let user_xml = build_windows_task_xml(exe, AUTOSTART_ARG, false);
        assert!(user_xml.contains("<RunLevel>LeastPrivilege</RunLevel>"));
    }

    #[test]
    fn windows_run_command_strips_verbatim_prefix() {
        let local = Path::new(r"\\?\D:\Apps\GameAccel\game-accel.exe");
        assert_eq!(
            format_windows_run_command(local, AUTOSTART_ARG),
            "\"D:\\Apps\\GameAccel\\game-accel.exe\" --autostart"
        );
        let unc = Path::new(r"\\?\UNC\server\share\game-accel.exe");
        assert_eq!(
            format_windows_run_command(unc, AUTOSTART_ARG),
            "\"\\\\server\\share\\game-accel.exe\" --autostart"
        );
    }

    #[test]
    fn macos_launch_agent_plist_escapes_path_and_disables_keep_alive() {
        let plist = render_macos_launch_agent_plist(
            "/Applications/Game & <Accel>.app/Contents/MacOS/game-accel",
        );
        assert!(plist.contains("<string>local.game-accel.gui</string>"));
        assert!(plist.contains(
            "<string>/Applications/Game &amp; &lt;Accel&gt;.app/Contents/MacOS/game-accel</string>"
        ));
        assert!(plist.contains("<string>--autostart</string>"));
        assert!(plist.contains("<key>RunAtLoad</key>\n    <true/>"));
        assert!(plist.contains("<key>KeepAlive</key>\n    <false/>"));
    }
}
