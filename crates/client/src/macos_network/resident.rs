//! Platform-independent launch decision, fixed paths, `launchd` plist generation, and
//! install/uninstall shell scripts for the macOS resident privileged network helper.
//!
//! A resident `LaunchDaemon` is only trusted and used directly when both its root-owned
//! registration marker (regular plist file under `/Library/LaunchDaemons/`) exists and its
//! control socket is accepting connections. Otherwise the client falls back to the one-shot
//! `osascript` elevation path.

use anyhow::{Result, ensure};
#[cfg(target_os = "macos")]
use std::path::Path;
#[cfg(target_os = "macos")]
use std::time::Duration;

/// `launchd` job label for the resident macOS network service.
pub(crate) const SERVICE_LABEL: &str = "local.game-accel.network-helper";

/// `launchd` service target in the system domain.
pub(crate) const SERVICE_TARGET: &str = "system/local.game-accel.network-helper";

/// `launchd` daemon plist path.
pub(crate) const PLIST_PATH: &str = "/Library/LaunchDaemons/local.game-accel.network-helper.plist";

/// Root-owned privileged helper directory.
pub(crate) const HELPER_BIN_DIR: &str = "/Library/PrivilegedHelperTools";

/// Fixed root-owned executable copy referenced by the `launchd` plist (never the user-writable `.app`).
pub(crate) const HELPER_BIN_PATH: &str =
    "/Library/PrivilegedHelperTools/local.game-accel.network-helper";

/// Root-owned (`0755`) runtime directory for the resident control socket, kept separate from
/// `/private/var/db/gameaccel-network`.
pub(crate) const SOCKET_DIR: &str = "/private/var/run/gameaccel-network";

/// Fixed Unix domain socket path exposed by the resident macOS network service.
pub(crate) const SOCKET_PATH: &str = "/private/var/run/gameaccel-network/control";

/// CLI flag passed to the resident service process in `ProgramArguments`.
pub(crate) const SERVICE_ARG: &str = "--macos-network-service";

/// CLI flag used during uninstall to restore leftover proxy/route state before removing files.
pub(crate) const RESTORE_ARG: &str = "--macos-network-restore";

/// Short timeout for probing or connecting to the resident control socket.
#[cfg(target_os = "macos")]
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_millis(300);

/// Strategy chosen before connecting to the macOS privileged network helper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HelperLaunch {
    /// Connect directly to the already-running resident helper socket (no password prompt).
    ConnectResident,
    /// Spawn a temporary one-shot helper through `osascript` administrator authorization.
    SpawnOneshot,
}

/// High-level action taken by `acquire` after checking the LaunchDaemon marker, live socket,
/// and installed helper SHA-256 digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResidentAction {
    /// Marker, digest, and live socket all match: connect directly without prompting.
    ConnectResident,
    /// Marker and digest match, but the socket is not listening: fall back to one-shot
    /// elevation without re-installing the LaunchDaemon.
    SpawnOneshot,
    /// Plist missing, installed helper unreadable, or digest differs from the running binary:
    /// install or upgrade the LaunchDaemon first.
    InstallAndConnect,
}

/// Observed state of the macOS resident LaunchDaemon for Settings UI display.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResidentServiceStatus {
    /// Registration plist is absent.
    NotInstalled,
    /// Plist exists, but the installed helper binary is unreadable or its SHA-256 differs from
    /// the running app binary.
    NeedsUpgrade,
    /// Plist and helper digest match, and the control socket is accepting connections.
    Running,
    /// Plist and helper digest match, but the control socket is not accepting connections.
    InstalledNotRunning,
}

/// Decide whether to connect to the resident helper socket or fall back to one-shot elevation.
pub(crate) const fn decide_helper_launch(marker_exists: bool, socket_alive: bool) -> HelperLaunch {
    if marker_exists && socket_alive {
        HelperLaunch::ConnectResident
    } else {
        HelperLaunch::SpawnOneshot
    }
}

fn digest_matches(installed_digest: Option<&str>, current_digest: &str) -> bool {
    !current_digest.is_empty()
        && installed_digest.is_some_and(|installed| installed.eq_ignore_ascii_case(current_digest))
}

/// Decide the full resident-service action from marker presence, socket liveness, installed
/// helper SHA-256 digest (if readable), and current executable SHA-256 digest.
pub(crate) fn decide_resident_action(
    marker_exists: bool,
    socket_alive: bool,
    installed_digest: Option<&str>,
    current_digest: &str,
) -> ResidentAction {
    if !marker_exists || !digest_matches(installed_digest, current_digest) {
        return ResidentAction::InstallAndConnect;
    }
    match decide_helper_launch(marker_exists, socket_alive) {
        HelperLaunch::ConnectResident => ResidentAction::ConnectResident,
        HelperLaunch::SpawnOneshot => ResidentAction::SpawnOneshot,
    }
}

/// Classify the resident service state for UI display, taking SHA-256 version drift into account.
pub(crate) fn classify_resident_status(
    marker_exists: bool,
    socket_alive: bool,
    installed_digest: Option<&str>,
    current_digest: &str,
) -> ResidentServiceStatus {
    if !marker_exists {
        return ResidentServiceStatus::NotInstalled;
    }
    if !digest_matches(installed_digest, current_digest) {
        return ResidentServiceStatus::NeedsUpgrade;
    }
    if socket_alive {
        ResidentServiceStatus::Running
    } else {
        ResidentServiceStatus::InstalledNotRunning
    }
}

pub(crate) fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn escape_xml_text(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            other => escaped.push(other),
        }
    }
    escaped
}

fn normalize_sha256_hex(digest: &str) -> Result<String> {
    ensure!(
        digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
        "常驻服务安装摘要必须是 64 位十六进制 SHA-256"
    );
    Ok(digest.to_ascii_lowercase())
}

/// Render the `launchd` property list XML for the resident macOS network service.
pub(crate) fn render_launchd_plist(executable: &str) -> String {
    let escaped_exe = escape_xml_text(executable);
    let escaped_socket = escape_xml_text(SOCKET_PATH);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{SERVICE_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{escaped_exe}</string>
        <string>{SERVICE_ARG}</string>
        <string>{escaped_socket}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
</dict>
</plist>
"#
    )
}

/// Build the root shell script that installs or upgrades the resident macOS LaunchDaemon.
///
/// Copies `source_exe` into `/Library/PrivilegedHelperTools`, verifies its SHA-256 against
/// `sha256_hex`, installs the `launchd` plist pointing at the fixed root-owned copy, ensures
/// the socket directory permissions, and enables + bootstraps the daemon.
pub(crate) fn build_install_script(source_exe: &str, sha256_hex: &str) -> Result<String> {
    ensure!(!source_exe.is_empty(), "源可执行文件路径不能为空");
    let digest = normalize_sha256_hex(sha256_hex)?;
    let plist = render_launchd_plist(HELPER_BIN_PATH);
    Ok(format!(
        "set -eu; umask 022; \
         tmp_bin=''; tmp_plist=''; \
         trap 'if [ -n \"$tmp_bin\" ]; then /bin/rm -f \"$tmp_bin\"; fi; \
               if [ -n \"$tmp_plist\" ]; then /bin/rm -f \"$tmp_plist\"; fi' EXIT; \
         /bin/launchctl bootout {target} >/dev/null 2>&1 || true; \
         i=0; while /bin/launchctl print {target} >/dev/null 2>&1 && [ \"$i\" -lt 30 ]; do /bin/sleep 0.1; i=$((i + 1)); done; \
         if [ -L {helper_dir} ]; then exit 1; fi; \
         /bin/mkdir -p {helper_dir}; \
         /usr/sbin/chown root:wheel {helper_dir}; \
         /bin/chmod 0755 {helper_dir}; \
         /bin/mkdir -p '/Library/LaunchDaemons'; \
         tmp_bin=$(/usr/bin/mktemp {helper_tmp}); \
         tmp_plist=$(/usr/bin/mktemp {plist_tmp}); \
         /bin/cp {src} \"$tmp_bin\"; \
         actual=$(/usr/bin/shasum -a 256 \"$tmp_bin\"); \
         test \"${{actual%% *}}\" = {digest}; \
         /usr/sbin/chown root:wheel \"$tmp_bin\"; \
         /bin/chmod 0755 \"$tmp_bin\"; \
         /bin/mv -f \"$tmp_bin\" {helper_bin}; \
         tmp_bin=''; \
         /usr/bin/printf '%s' {plist} > \"$tmp_plist\"; \
         /usr/sbin/chown root:wheel \"$tmp_plist\"; \
         /bin/chmod 0644 \"$tmp_plist\"; \
         /bin/mv -f \"$tmp_plist\" {plist_path}; \
         tmp_plist=''; \
         if [ -L {socket_dir} ]; then exit 1; fi; \
         /bin/mkdir -p {socket_dir}; \
         /usr/sbin/chown root:wheel {socket_dir}; \
         /bin/chmod 0755 {socket_dir}; \
         /bin/launchctl enable {target}; \
         boot_ok=0; \
         for i in 1 2 3 4 5; do \
             if /bin/launchctl bootstrap system {plist_path}; then boot_ok=1; break; fi; \
             /bin/sleep 0.3; \
         done; \
         test \"$boot_ok\" -eq 1",
        target = shell_quote(SERVICE_TARGET),
        helper_dir = shell_quote(HELPER_BIN_DIR),
        helper_tmp = shell_quote(&format!("{HELPER_BIN_PATH}.tmp.XXXXXX")),
        plist_tmp = shell_quote(&format!("{PLIST_PATH}.tmp.XXXXXX")),
        src = shell_quote(source_exe),
        digest = shell_quote(&digest),
        helper_bin = shell_quote(HELPER_BIN_PATH),
        plist = shell_quote(&plist),
        plist_path = shell_quote(PLIST_PATH),
        socket_dir = shell_quote(SOCKET_DIR),
    ))
}

/// Build the root shell script that unloads the resident macOS LaunchDaemon, runs
/// `--macos-network-restore` on the installed root-owned binary, and only removes the plist,
/// helper copy, and control socket once restoration succeeds.
///
/// Intentionally leaves `/private/var/db/gameaccel-network` intact.
pub(crate) fn build_uninstall_script() -> String {
    format!(
        "set -eu; \
         /bin/launchctl bootout {target} >/dev/null 2>&1 || true; \
         i=0; while /bin/launchctl print {target} >/dev/null 2>&1 && [ \"$i\" -lt 30 ]; do /bin/sleep 0.1; i=$((i + 1)); done; \
         if [ -L {helper_bin} ]; then exit 1; fi; \
         if [ -f {helper_bin} ]; then \
             test \"$(/usr/bin/stat -f '%u' {helper_bin})\" = '0'; \
             /usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin {helper_bin} {restore_arg}; \
         fi; \
         /bin/rm -f {plist_path} {helper_bin} {socket_path}",
        target = shell_quote(SERVICE_TARGET),
        helper_bin = shell_quote(HELPER_BIN_PATH),
        restore_arg = shell_quote(RESTORE_ARG),
        plist_path = shell_quote(PLIST_PATH),
        socket_path = shell_quote(SOCKET_PATH),
    )
}

#[cfg(target_os = "macos")]
fn is_regular_marker(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_file())
}

#[cfg(target_os = "macos")]
async fn is_socket_alive(path: &Path, timeout: Duration) -> bool {
    tokio::time::timeout(timeout, tokio::net::UnixStream::connect(path))
        .await
        .is_ok_and(|res| res.is_ok())
}

/// Probe `(marker_exists, socket_alive)` for the resident macOS service.
///
/// Always returns `(false, false)` on non-macOS platforms without touching the filesystem or
/// sockets.
pub(crate) async fn probe_resident() -> (bool, bool) {
    #[cfg(target_os = "macos")]
    {
        let marker_exists = is_regular_marker(Path::new(PLIST_PATH));
        if !marker_exists {
            return (false, false);
        }
        let socket_alive = is_socket_alive(Path::new(SOCKET_PATH), CONNECT_TIMEOUT).await;
        (true, socket_alive)
    }
    #[cfg(not(target_os = "macos"))]
    {
        (false, false)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        HELPER_BIN_PATH, HelperLaunch, PLIST_PATH, RESTORE_ARG, ResidentAction,
        ResidentServiceStatus, SERVICE_ARG, SERVICE_LABEL, SOCKET_DIR, SOCKET_PATH,
        build_install_script, build_uninstall_script, classify_resident_status,
        decide_helper_launch, decide_resident_action, render_launchd_plist,
    };

    #[test]
    fn resident_paths_and_label_match_spec() {
        assert_eq!(SERVICE_LABEL, "local.game-accel.network-helper");
        assert_eq!(
            PLIST_PATH,
            "/Library/LaunchDaemons/local.game-accel.network-helper.plist"
        );
        assert_eq!(
            HELPER_BIN_PATH,
            "/Library/PrivilegedHelperTools/local.game-accel.network-helper"
        );
        assert_eq!(SOCKET_DIR, "/private/var/run/gameaccel-network");
        assert_eq!(SOCKET_PATH, "/private/var/run/gameaccel-network/control");
        assert!(!SOCKET_DIR.starts_with("/private/var/db/gameaccel-network"));
    }

    #[test]
    fn connects_resident_when_marker_exists_and_socket_is_alive() {
        assert_eq!(
            decide_helper_launch(true, true),
            HelperLaunch::ConnectResident
        );
    }

    #[test]
    fn falls_back_to_oneshot_when_marker_or_socket_is_unavailable() {
        assert_eq!(
            decide_helper_launch(true, false),
            HelperLaunch::SpawnOneshot
        );
        assert_eq!(
            decide_helper_launch(false, true),
            HelperLaunch::SpawnOneshot
        );
        assert_eq!(
            decide_helper_launch(false, false),
            HelperLaunch::SpawnOneshot
        );
    }

    #[test]
    fn resident_action_installs_when_uninstalled_unreadable_or_digest_mismatches() {
        let current = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let old = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

        // Not installed (no plist marker)
        assert_eq!(
            decide_resident_action(false, false, None, current),
            ResidentAction::InstallAndConnect
        );
        assert_eq!(
            decide_resident_action(false, true, Some(current), current),
            ResidentAction::InstallAndConnect
        );
        // Marker present, but installed helper copy cannot be read
        assert_eq!(
            decide_resident_action(true, true, None, current),
            ResidentAction::InstallAndConnect
        );
        // Digest mismatch (upgrade required regardless of socket liveness)
        assert_eq!(
            decide_resident_action(true, true, Some(old), current),
            ResidentAction::InstallAndConnect
        );
        assert_eq!(
            decide_resident_action(true, false, Some(old), current),
            ResidentAction::InstallAndConnect
        );
    }

    #[test]
    fn resident_action_connects_when_digest_and_socket_match_and_falls_back_when_socket_down() {
        let current = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        assert_eq!(
            decide_resident_action(true, true, Some(current), current),
            ResidentAction::ConnectResident
        );
        assert_eq!(
            decide_resident_action(true, false, Some(current), current),
            ResidentAction::SpawnOneshot
        );
    }

    #[test]
    fn resident_status_distinguishes_not_installed_upgrade_running_and_stopped() {
        let current = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let old = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

        assert_eq!(
            classify_resident_status(false, false, None, current),
            ResidentServiceStatus::NotInstalled
        );
        assert_eq!(
            classify_resident_status(false, true, Some(current), current),
            ResidentServiceStatus::NotInstalled
        );
        assert_eq!(
            classify_resident_status(true, true, None, current),
            ResidentServiceStatus::NeedsUpgrade
        );
        assert_eq!(
            classify_resident_status(true, true, Some(old), current),
            ResidentServiceStatus::NeedsUpgrade
        );
        assert_eq!(
            classify_resident_status(true, false, Some(old), current),
            ResidentServiceStatus::NeedsUpgrade
        );
        assert_eq!(
            classify_resident_status(true, true, Some(current), current),
            ResidentServiceStatus::Running
        );
        assert_eq!(
            classify_resident_status(true, false, Some(current), current),
            ResidentServiceStatus::InstalledNotRunning
        );
    }

    #[test]
    fn plist_contains_expected_keys_arguments_and_excludes_oneshot_flag() {
        let exe = "/Applications/GameAccel.app/Contents/MacOS/game-accel";
        let plist = render_launchd_plist(exe);

        assert!(plist.contains(&format!(
            "<key>Label</key>\n    <string>{SERVICE_LABEL}</string>"
        )));
        assert!(plist.contains(&format!(
            "<key>ProgramArguments</key>\n    <array>\n        <string>{exe}</string>\n        <string>{SERVICE_ARG}</string>\n        <string>{SOCKET_PATH}</string>\n    </array>"
        )));
        assert!(plist.contains("<key>RunAtLoad</key>\n    <true/>"));
        assert!(plist.contains("<key>KeepAlive</key>\n    <true/>"));
        assert!(!plist.contains("--macos-network-helper"));
    }

    #[test]
    fn plist_escapes_xml_special_chars_in_executable_path() {
        let exe = "/Applications/Game & <Accel>/bin/game-accel";
        let plist = render_launchd_plist(exe);

        assert!(
            plist
                .contains("<string>/Applications/Game &amp; &lt;Accel&gt;/bin/game-accel</string>")
        );
        assert!(!plist.contains("Game & <Accel>"));
    }

    #[test]
    fn install_script_verifies_digest_uses_fixed_helper_copy_and_bootstraps_system() {
        let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let src = "/Applications/Game's Accel.app/Contents/MacOS/game-accel";
        let script = build_install_script(src, digest).unwrap();

        assert!(script.contains(digest));
        assert!(script.contains(HELPER_BIN_PATH));
        assert!(script.contains("launchctl bootout"));
        assert!(script.contains("shasum -a 256"));
        assert!(script.contains("chown root:wheel"));
        assert!(script.contains("chmod 0755"));
        assert!(script.contains("chmod 0644"));
        assert!(script.contains("launchctl enable"));
        assert!(script.contains("launchctl bootstrap system"));
        assert!(script.contains("launchctl print"));
        let trap_pos = script.find("trap '").unwrap();
        let mktemp_pos = script.find("/usr/bin/mktemp").unwrap();
        assert!(trap_pos < mktemp_pos);
        assert!(script.contains("'/Applications/Game'\\''s Accel.app/Contents/MacOS/game-accel'"));
        assert!(script.contains(&format!("<string>{HELPER_BIN_PATH}</string>")));
        assert!(script.contains(&format!("<string>{SERVICE_ARG}</string>")));
        assert!(!script.contains("--macos-network-helper"));
    }

    #[test]
    fn install_script_rejects_invalid_sha256_digest() {
        let src = "/Applications/GameAccel.app/Contents/MacOS/game-accel";
        assert!(build_install_script(src, "short").is_err());
        assert!(
            build_install_script(
                src,
                "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
            )
            .is_err()
        );
        assert!(
            build_install_script(
                src,
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd;id"
            )
            .is_err()
        );
        assert!(
            build_install_script(
                "",
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            )
            .is_err()
        );
    }

    #[test]
    fn uninstall_script_runs_restore_before_cleanup_and_preserves_recovery_db() {
        let script = build_uninstall_script();

        let bootout_pos = script.find("launchctl bootout").unwrap();
        let wait_pos = script.find("launchctl print").unwrap();
        let owner_pos = script.find("/usr/bin/stat -f '%u'").unwrap();
        let restore_pos = script.find(RESTORE_ARG).unwrap();
        let rm_pos = script.find("/bin/rm -f").unwrap();
        assert!(bootout_pos < wait_pos);
        assert!(wait_pos < owner_pos);
        assert!(owner_pos < restore_pos);
        assert!(restore_pos < rm_pos);
        assert!(script.contains(HELPER_BIN_PATH));
        assert!(script.contains(PLIST_PATH));
        assert!(script.contains(SOCKET_PATH));
        assert!(!script.contains("/private/var/db/gameaccel-network"));
    }

    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn non_macos_probe_returns_false_false() {
        assert_eq!(super::probe_resident().await, (false, false));
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_marker_rejects_symlinks_and_socket_rejects_stale_files() {
        use super::{CONNECT_TIMEOUT, is_regular_marker, is_socket_alive};
        use std::os::unix::fs::symlink;

        let dir = super::super::SocketDirectory::create().unwrap();
        let regular = dir.0.join("marker.plist");
        std::fs::write(&regular, b"plist").unwrap();
        let link = dir.0.join("link.plist");
        symlink(&regular, &link).unwrap();

        assert!(is_regular_marker(&regular));
        assert!(!is_regular_marker(&link));
        assert!(!is_regular_marker(&dir.0));

        let sock_path = dir.0.join("probe.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        assert!(is_socket_alive(&sock_path, CONNECT_TIMEOUT).await);

        // Dropping the listener leaves a stale socket file on disk that nobody listens on.
        drop(listener);
        assert!(sock_path.exists());
        assert!(!is_socket_alive(&sock_path, CONNECT_TIMEOUT).await);
        let _ = std::fs::remove_file(&sock_path);
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&regular);
    }
}
