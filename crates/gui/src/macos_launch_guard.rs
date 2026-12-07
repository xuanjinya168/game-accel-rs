//! macOS launch-location guard against AppTranslocation and running directly from a DMG or
//! Downloads folder.
//!
//! Pure classification and atomic bundle-swap helpers are compiled on all platforms so they are
//! unit-tested on Windows as well as macOS; the interactive `osascript` / `ditto` / `open`
//! flow only compiles and runs on macOS.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LaunchLocation {
    /// Bare executable outside any `.app` bundle (e.g. `cargo run` in development).
    NotInBundle,
    /// `.app` bundle already lives inside `/Applications` or `~/Applications`.
    Allowed,
    /// `.app` bundle is mounted outside the standard Applications folders (DMG, Downloads, etc.).
    Movable { bundle: PathBuf },
    /// Gatekeeper relocated the bundle into a read-only `AppTranslocation` path.
    Translocated,
}

#[cfg(target_os = "macos")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LaunchDisposition {
    Continue,
    Exit,
}

#[cfg(any(target_os = "macos", test))]
fn canonical_allowed_root(path: &Path) -> Option<PathBuf> {
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return None;
    }
    std::fs::canonicalize(path).ok()
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn evaluate_install_location_with_roots(
    executable: &Path,
    home: &Path,
    system_applications: &Path,
) -> LaunchLocation {
    if executable
        .components()
        .any(|c| c.as_os_str() == "AppTranslocation")
    {
        return LaunchLocation::Translocated;
    }

    let Some(bundle) = executable.ancestors().find(|ancestor| {
        ancestor
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
    }) else {
        return LaunchLocation::NotInBundle;
    };

    let Ok(canonical_bundle) = std::fs::canonicalize(bundle) else {
        return LaunchLocation::NotInBundle;
    };

    let system_root = canonical_allowed_root(system_applications);
    let user_root = canonical_allowed_root(&home.join("Applications"));
    let allowed = system_root
        .as_ref()
        .is_some_and(|root| canonical_bundle.starts_with(root))
        || user_root
            .as_ref()
            .is_some_and(|root| canonical_bundle.starts_with(root));

    if allowed {
        LaunchLocation::Allowed
    } else {
        LaunchLocation::Movable {
            bundle: canonical_bundle,
        }
    }
}

#[cfg(any(target_os = "macos", test))]
fn sibling_swap_path(destination: &Path, label: &str) -> PathBuf {
    let name = destination
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("GameAccel.app");
    destination.with_file_name(format!(".{name}.{label}-{}", std::process::id()))
}

#[cfg(any(target_os = "macos", test))]
fn activate_staged_bundle(
    staging: &Path,
    destination: &Path,
    backup: &Path,
) -> std::io::Result<Option<PathBuf>> {
    let staging_meta = std::fs::symlink_metadata(staging)?;
    if staging_meta.file_type().is_symlink() || !staging_meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "staged application is not a regular bundle directory",
        ));
    }

    let had_destination = std::fs::symlink_metadata(destination).is_ok();
    if had_destination {
        std::fs::rename(destination, backup)?;
    }
    if let Err(error) = std::fs::rename(staging, destination) {
        if had_destination {
            let _ = std::fs::rename(backup, destination);
        }
        return Err(error);
    }
    Ok(had_destination.then(|| backup.to_path_buf()))
}

#[cfg(any(target_os = "macos", test))]
fn escape_osascript(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[cfg(target_os = "macos")]
pub(crate) fn enforce_before_initialization() -> LaunchDisposition {
    let Ok(executable) = std::env::current_exe() else {
        return LaunchDisposition::Continue;
    };
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return LaunchDisposition::Continue;
    };

    match evaluate_install_location_with_roots(&executable, &home, Path::new("/Applications")) {
        LaunchLocation::NotInBundle | LaunchLocation::Allowed => LaunchDisposition::Continue,
        LaunchLocation::Translocated => {
            show_message(
                "GameAccel 当前运行在 macOS 临时隔离路径（AppTranslocation）中。\n\n请先将 GameAccel.app 拖入「应用程序（/Applications）」文件夹后再打开。",
            );
            LaunchDisposition::Exit
        }
        LaunchLocation::Movable { bundle } => prompt_move_and_relaunch(&bundle, &home),
    }
}

#[cfg(target_os = "macos")]
fn dir_is_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".game-accel-probe-{}", std::process::id()));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(file) => {
            drop(file);
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

#[cfg(target_os = "macos")]
fn remove_existing_target(path: &Path) -> std::io::Result<()> {
    let metadata = std::fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || metadata.is_file() {
        std::fs::remove_file(path)
    } else {
        std::fs::remove_dir_all(path)
    }
}

#[cfg(target_os = "macos")]
fn prompt_move_and_relaunch(bundle: &Path, home: &Path) -> LaunchDisposition {
    let system_root = Path::new("/Applications");
    let destination_root = if dir_is_writable(system_root) {
        system_root.to_path_buf()
    } else {
        home.join("Applications")
    };
    let Some(bundle_name) = bundle.file_name() else {
        return LaunchDisposition::Continue;
    };
    let destination = destination_root.join(bundle_name);
    let prompt = if destination.exists() {
        format!(
            "建议将 GameAccel 移至「{}」以保证常驻助手与版本升级正常。\n\n目标位置已有同名应用，是否替换并重新打开？",
            destination.display()
        )
    } else {
        format!(
            "建议将 GameAccel 移至「{}」以保证常驻助手与版本升级正常。\n\n是否现在移入并重新打开？",
            destination.display()
        )
    };
    if !confirm_move(&prompt) {
        return LaunchDisposition::Continue;
    }

    if let Err(error) = std::fs::create_dir_all(&destination_root) {
        show_message(&format!("创建应用程序目录失败：{error}"));
        return LaunchDisposition::Continue;
    }

    let staging = sibling_swap_path(&destination, "installing");
    let backup = sibling_swap_path(&destination, "backup");
    let _ = remove_existing_target(&staging);
    let _ = remove_existing_target(&backup);

    let copied = std::process::Command::new("/usr/bin/ditto")
        .arg(bundle)
        .arg(&staging)
        .status()
        .is_ok_and(|s| s.success());
    if !copied {
        let _ = remove_existing_target(&staging);
        show_message("复制 GameAccel.app 失败，请手动将其拖入「应用程序」文件夹。");
        return LaunchDisposition::Continue;
    }

    let backup_path = match activate_staged_bundle(&staging, &destination, &backup) {
        Ok(backup_path) => backup_path,
        Err(error) => {
            let _ = remove_existing_target(&staging);
            show_message(&format!("替换应用程序失败：{error}"));
            return LaunchDisposition::Continue;
        }
    };

    let relaunched = std::process::Command::new("/usr/bin/open")
        .args(["-n"])
        .arg(&destination)
        .status()
        .is_ok_and(|s| s.success());
    if !relaunched {
        if let Some(backup_path) = backup_path.as_ref() {
            let _ = remove_existing_target(&staging);
            if std::fs::rename(&destination, &staging).is_ok() {
                let _ = std::fs::rename(backup_path, &destination);
                let _ = remove_existing_target(&staging);
            }
        }
        show_message("已移入「应用程序」但自动重新打开失败，请从「应用程序」手动打开 GameAccel。");
        return LaunchDisposition::Exit;
    }

    if let Some(backup_path) = backup_path {
        let _ = remove_existing_target(&backup_path);
    }
    LaunchDisposition::Exit
}

#[cfg(target_os = "macos")]
fn confirm_move(message: &str) -> bool {
    let keep = "暂时继续";
    let move_btn = "移至应用程序";
    let script = format!(
        "display dialog \"{}\" buttons {{\"{}\", \"{}\"}} default button \"{}\" with icon caution",
        escape_osascript(message),
        keep,
        move_btn,
        move_btn,
    );
    let expected = format!("button returned:{move_btn}");
    std::process::Command::new("/usr/bin/osascript")
        .args(["-e", &script])
        .output()
        .is_ok_and(|out| {
            out.status.success() && String::from_utf8_lossy(&out.stdout).contains(&expected)
        })
}

#[cfg(target_os = "macos")]
fn show_message(message: &str) {
    let ok = "我知道了";
    let script = format!(
        "display dialog \"{}\" buttons {{\"{}\"}} default button \"{}\" with icon caution",
        escape_osascript(message),
        ok,
        ok,
    );
    let _ = std::process::Command::new("/usr/bin/osascript")
        .args(["-e", &script])
        .status();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_bundle_exe(bundle: &Path) -> PathBuf {
        let exe = bundle.join("Contents/MacOS/game-accel");
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        std::fs::write(&exe, b"app").unwrap();
        exe
    }

    #[test]
    fn translocated_and_non_bundle_paths_are_classified_correctly() {
        let home = Path::new("/Users/tester");
        let system = Path::new("/Applications");
        let translocated = Path::new(
            "/private/var/folders/xx/T/AppTranslocation/ABC/d/GameAccel.app/Contents/MacOS/game-accel",
        );
        assert_eq!(
            evaluate_install_location_with_roots(translocated, home, system),
            LaunchLocation::Translocated
        );
        let dev_bin = Path::new("/Users/tester/src/game-accel-rs/target/debug/game-accel");
        assert_eq!(
            evaluate_install_location_with_roots(dev_bin, home, system),
            LaunchLocation::NotInBundle
        );
    }

    #[test]
    fn bundles_in_allowed_roots_are_accepted_and_outside_are_movable() {
        let root = std::env::temp_dir().join(format!("ga-launch-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        let system = root.join("Applications");
        let user_apps = home.join("Applications");
        let downloads = home.join("Downloads");

        let sys_exe = make_bundle_exe(&system.join("GameAccel.app"));
        let usr_exe = make_bundle_exe(&user_apps.join("GameAccel.app"));
        let dl_exe = make_bundle_exe(&downloads.join("GameAccel.app"));

        assert_eq!(
            evaluate_install_location_with_roots(&sys_exe, &home, &system),
            LaunchLocation::Allowed
        );
        assert_eq!(
            evaluate_install_location_with_roots(&usr_exe, &home, &system),
            LaunchLocation::Allowed
        );
        assert!(matches!(
            evaluate_install_location_with_roots(&dl_exe, &home, &system),
            LaunchLocation::Movable { .. }
        ));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn staged_bundle_activation_replaces_and_rolls_back_on_failure() {
        let root = std::env::temp_dir().join(format!("ga-launch-swap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dest = root.join("GameAccel.app");
        let staging = sibling_swap_path(&dest, "installing");
        let backup = sibling_swap_path(&dest, "backup");

        std::fs::create_dir_all(&dest).unwrap();
        std::fs::write(dest.join("ver"), b"old").unwrap();
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::write(staging.join("ver"), b"new").unwrap();

        let prev = activate_staged_bundle(&staging, &dest, &backup).unwrap();
        assert_eq!(prev, Some(backup.clone()));
        assert_eq!(std::fs::read(dest.join("ver")).unwrap(), b"new");
        assert_eq!(std::fs::read(backup.join("ver")).unwrap(), b"old");

        // Reject non-directory staging without touching destination.
        let bad_staging = root.join(".bad-staging");
        std::fs::write(&bad_staging, b"not-a-dir").unwrap();
        assert!(activate_staged_bundle(&bad_staging, &dest, &backup).is_err());
        assert_eq!(std::fs::read(dest.join("ver")).unwrap(), b"new");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn escape_osascript_escapes_quotes_backslashes_and_newlines() {
        assert_eq!(escape_osascript("a\\b\"c\nd"), "a\\\\b\\\"c\\nd");
    }
}
