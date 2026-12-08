//! 应用内更新，背后是 GitHub Releases。
//! 流程：查 `releases/latest`，拉取 `SHA256SUMS.txt` 找到当前平台安装包并校验 SHA-256：
//! - Windows：下载 Inno Setup 安装包并静默运行（就地升级并重启）；
//! - macOS（Apple Silicon）：下载 DMG，校验并提取 `GameAccel.app` 后原子替换当前应用包并重启
//!   （非 `/Applications` 或 `~/Applications` 下的开发/临时副本则打开 DMG 供手动拖入）。

#[cfg(any(target_os = "macos", test))]
use super::macos_launch_guard;
use crate::logger::log_line;
#[cfg(any(target_os = "macos", test))]
use anyhow::ensure;
use anyhow::{Context as _, Result, anyhow, bail};
use eframe::egui;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;

pub const REPO: &str = "xuanjinya168/game-accel-rs";
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// 启动后不久做第一次自动检查，然后周期性进行。
const FIRST_AUTO_CHECK_DELAY: Duration = Duration::from_secs(8);
const AUTO_CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

#[derive(Debug, Clone)]
pub struct ReleaseInfo {
    pub version: String,
    pub html_url: String,
    pub installer_url: String,
    pub installer_name: String,
    pub expected_sha256: String,
}

impl ReleaseInfo {
    /// 当前平台是否具备可下载校验的安装包（否则退回打开 Release 页面）。
    pub fn can_download(&self) -> bool {
        !self.installer_url.is_empty() && !self.expected_sha256.is_empty()
    }
}

#[derive(Debug, Clone, Default)]
pub enum UpdateStatus {
    #[default]
    Idle,
    Checking,
    UpToDate {
        checked_at: String,
    },
    Available(ReleaseInfo),
    Downloading {
        info: ReleaseInfo,
        downloaded: u64,
        total: Option<u64>,
    },
    Ready {
        info: ReleaseInfo,
        installer: PathBuf,
    },
    Installing(ReleaseInfo),
    Failed(String),
}

impl UpdateStatus {
    pub fn is_busy(&self) -> bool {
        matches!(
            self,
            Self::Checking | Self::Downloading { .. } | Self::Installing(_)
        )
    }
}

pub struct Updater {
    status: Arc<Mutex<UpdateStatus>>,
    next_auto_check: Instant,
}

impl Default for Updater {
    fn default() -> Self {
        Self {
            status: Arc::default(),
            next_auto_check: Instant::now() + FIRST_AUTO_CHECK_DELAY,
        }
    }
}

impl Updater {
    pub fn status(&self) -> UpdateStatus {
        self.status.lock().map(|s| s.clone()).unwrap_or_default()
    }

    pub fn set_status(&self, ctx: &egui::Context, new: UpdateStatus) {
        Self::set(&self.status, ctx, new);
    }

    /// 如果自动检查开启且当前仍处于启动后的初始 `Idle` 状态，返回距离首次检查的剩余时长，
    /// 便于静默桌面端（如无浮动胶囊的 macOS）安排一次定时重绘触发检查。
    pub fn time_until_initial_auto_check(&self, enabled: bool) -> Option<Duration> {
        if !enabled || !matches!(self.status(), UpdateStatus::Idle) {
            return None;
        }
        let remaining = self
            .next_auto_check
            .saturating_duration_since(Instant::now());
        (remaining <= Duration::from_secs(60)).then_some(remaining)
    }

    fn set(status: &Arc<Mutex<UpdateStatus>>, ctx: &egui::Context, new: UpdateStatus) {
        if let Ok(mut s) = status.lock() {
            *s = new;
        }
        ctx.request_repaint_of(egui::ViewportId::ROOT);
    }

    /// 到点就做周期性后台检查。还没到点时很快返回。
    pub fn tick_auto_check(
        &mut self,
        enabled: bool,
        rt: &tokio::runtime::Runtime,
        ctx: &egui::Context,
    ) {
        if !enabled || Instant::now() < self.next_auto_check {
            return;
        }
        self.next_auto_check = Instant::now() + AUTO_CHECK_INTERVAL;
        // 不要覆盖正在下载、已经就绪的安装包，或还显示着的结果。
        if matches!(
            self.status(),
            UpdateStatus::Idle | UpdateStatus::UpToDate { .. }
        ) {
            self.check(rt, ctx, true);
        }
    }

    /// 立刻触发一次更新检查（例如用户把自动检查从关拨到开），
    /// 并把下一次周期性后台检查推后，避免连着触发两次。
    pub fn trigger_check_now(&mut self, rt: &tokio::runtime::Runtime, ctx: &egui::Context) {
        self.next_auto_check = Instant::now() + AUTO_CHECK_INTERVAL;
        if matches!(
            self.status(),
            UpdateStatus::Idle | UpdateStatus::UpToDate { .. } | UpdateStatus::Failed(_)
        ) {
            self.check(rt, ctx, false);
        }
    }

    /// 向 GitHub 查询最新发布。`silent` 检查不把网络错误露出来。
    pub fn check(&self, rt: &tokio::runtime::Runtime, ctx: &egui::Context, silent: bool) {
        if self.status().is_busy() {
            return;
        }
        let status = self.status.clone();
        let ctx = ctx.clone();
        let prev = self.status();
        Self::set(&status, &ctx, UpdateStatus::Checking);
        rt.spawn(async move {
            let new = match fetch_latest().await {
                Ok(Some(info)) => {
                    log_line(
                        "INFO",
                        &format!("发现新版本 v{}（当前 v{CURRENT_VERSION}）", info.version),
                    );
                    UpdateStatus::Available(info)
                }
                Ok(None) => UpdateStatus::UpToDate {
                    checked_at: chrono::Local::now().format("%H:%M").to_string(),
                },
                Err(e) => {
                    log_line("WARN", &format!("检查更新失败: {e:#}"));
                    if silent {
                        prev
                    } else {
                        UpdateStatus::Failed(format!("检查更新失败：{e:#}"))
                    }
                }
            };
            Self::set(&status, &ctx, new);
        });
    }

    /// 下载并核对 `info` 对应的安装包。
    pub fn download(&self, rt: &tokio::runtime::Runtime, ctx: &egui::Context, info: ReleaseInfo) {
        if self.status().is_busy() {
            return;
        }
        let status = self.status.clone();
        let ctx = ctx.clone();
        Self::set(
            &status,
            &ctx,
            UpdateStatus::Downloading {
                info: info.clone(),
                downloaded: 0,
                total: None,
            },
        );
        rt.spawn(async move {
            let new = match download_and_verify(&info, &status, &ctx).await {
                Ok(installer) => {
                    log_line(
                        "INFO",
                        &format!("新版本安装包已下载并校验: {}", installer.display()),
                    );
                    UpdateStatus::Ready { info, installer }
                }
                Err(e) => {
                    log_line("WARN", &format!("下载更新失败: {e:#}"));
                    UpdateStatus::Failed(format!("下载更新失败：{e:#}"))
                }
            };
            Self::set(&status, &ctx, new);
        });
    }
}

fn http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(format!("game-accel/{CURRENT_VERSION}"))
        .connect_timeout(Duration::from_secs(15))
        .build()
        .context("创建 HTTP 客户端失败")
}

/// 不调用 `api.github.com` 就查询最新发布，避开它每 IP 每小时 60 次的未认证限流
/// （共用一个代理出口 IP 的用户很容易撞上）。
async fn fetch_latest() -> Result<Option<ReleaseInfo>> {
    let no_redirect = reqwest::Client::builder()
        .user_agent(format!("game-accel/{CURRENT_VERSION}"))
        .connect_timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("创建 HTTP 客户端失败")?;

    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let latest_url = format!("https://github.com/{REPO}/releases/latest?_t={ts}");
    let resp = tokio::time::timeout(
        Duration::from_secs(20),
        no_redirect
            .head(&latest_url)
            .header(reqwest::header::CACHE_CONTROL, "no-cache")
            .send(),
    )
    .await
    .context("连接 GitHub 超时")??;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !resp.status().is_redirection() {
        bail!("GitHub 返回异常状态码 {}", resp.status());
    }
    let location = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| anyhow!("GitHub 重定向缺少 Location 头"))?;
    let Some(tag) = parse_tag_from_location(location) else {
        // 例如还没有发布时被重定向到 `/releases`。
        return Ok(None);
    };

    let version = tag.trim_start_matches('v').to_string();
    if !is_newer(&version, CURRENT_VERSION) {
        return Ok(None);
    }

    let html_url = format!("https://github.com/{REPO}/releases/tag/{tag}");
    let Some((asset_suffix, asset_label)) =
        platform_asset_spec(std::env::consts::OS, std::env::consts::ARCH)
    else {
        log_line(
            "INFO",
            &format!("当前架构暂不支持应用内安装：发现新版本 v{version}，引导前往下载页"),
        );
        return Ok(Some(ReleaseInfo {
            version,
            html_url,
            installer_url: String::new(),
            installer_name: String::new(),
            expected_sha256: String::new(),
        }));
    };

    let client = http_client()?;
    let sums_url = format!("https://github.com/{REPO}/releases/download/{tag}/SHA256SUMS.txt");
    let sums_resp = tokio::time::timeout(Duration::from_secs(20), client.get(&sums_url).send())
        .await
        .context("获取 SHA256SUMS.txt 超时")??;
    if sums_resp.status() == reqwest::StatusCode::NOT_FOUND {
        bail!("新版本 v{version} 缺少 SHA256SUMS.txt 校验文件");
    }
    let sums = sums_resp
        .error_for_status()
        .context("下载 SHA256SUMS.txt 失败")?
        .text()
        .await
        .context("读取 SHA256SUMS.txt 失败")?;

    let (installer_name, expected_sha256) = find_asset_in_sha256sums(&sums, asset_suffix)
        .ok_or_else(|| anyhow!("新版本 v{version} 没有提供{asset_label}"))?;

    Ok(Some(ReleaseInfo {
        version,
        html_url,
        installer_url: format!(
            "https://github.com/{REPO}/releases/download/{tag}/{installer_name}"
        ),
        installer_name,
        expected_sha256,
    }))
}

fn platform_asset_spec(os: &str, arch: &str) -> Option<(&'static str, &'static str)> {
    match (os, arch) {
        ("windows", _) => Some(("-windows-x64-setup.exe", " Windows 安装包")),
        ("macos", "aarch64") => Some(("-macOS-arm64-network.dmg", " macOS 安装镜像")),
        _ => None,
    }
}

async fn download_and_verify(
    info: &ReleaseInfo,
    status: &Arc<Mutex<UpdateStatus>>,
    ctx: &egui::Context,
) -> Result<PathBuf> {
    let client = http_client()?;

    let dir = std::env::temp_dir().join("game-accel-update");
    tokio::fs::create_dir_all(&dir)
        .await
        .context("创建临时目录失败")?;
    let final_path = dir.join(&info.installer_name);
    let part_path = dir.join(format!("{}.part", info.installer_name));

    let mut resp = client
        .get(&info.installer_url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .context("下载安装包失败")?;
    let total = resp.content_length();
    let mut file = tokio::fs::File::create(&part_path)
        .await
        .context("创建临时文件失败")?;
    let mut hasher = ring::digest::Context::new(&ring::digest::SHA256);
    let mut downloaded: u64 = 0;
    let mut last_report = Instant::now();

    loop {
        let chunk = tokio::time::timeout(Duration::from_secs(30), resp.chunk())
            .await
            .context("下载超时（30 秒无数据）")?
            .context("下载中断")?;
        let Some(chunk) = chunk else { break };
        hasher.update(&chunk);
        file.write_all(&chunk).await.context("写入临时文件失败")?;
        downloaded += chunk.len() as u64;
        if last_report.elapsed() >= Duration::from_millis(150) {
            last_report = Instant::now();
            Updater::set(
                status,
                ctx,
                UpdateStatus::Downloading {
                    info: info.clone(),
                    downloaded,
                    total,
                },
            );
        }
    }
    file.flush().await.ok();
    drop(file);

    if let Some(t) = total
        && t != downloaded
    {
        let _ = tokio::fs::remove_file(&part_path).await;
        bail!("下载不完整（{downloaded}/{t} 字节）");
    }
    let actual = hex(hasher.finish().as_ref());
    if !actual.eq_ignore_ascii_case(&info.expected_sha256) {
        let _ = tokio::fs::remove_file(&part_path).await;
        bail!("安装包校验失败（SHA256 不匹配），已丢弃");
    }

    let _ = tokio::fs::remove_file(&final_path).await;
    tokio::fs::rename(&part_path, &final_path)
        .await
        .context("保存安装包失败")?;
    Ok(final_path)
}

/// 静默运行下载好的 Windows 安装包。Inno Setup 会关掉这个应用（重启管理器），
/// 就地升级安装，并启动新版本——只有当前实例已经提升权限时才提升
/// （`relaunch_admin`），否则以普通用户运行。
#[cfg(not(target_os = "macos"))]
pub fn launch_installer(installer: &Path, relaunch_admin: bool) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "shell32")]
        unsafe extern "system" {
            fn ShellExecuteW(
                hwnd: isize,
                op: *const u16,
                file: *const u16,
                params: *const u16,
                dir: *const u16,
                show: i32,
            ) -> isize;
        }
        let wide = |s: &std::ffi::OsStr| s.encode_wide().chain(Some(0)).collect::<Vec<u16>>();
        let op = wide("open".as_ref());
        let file = wide(installer.as_os_str());
        let mut args = "/SILENT /SUPPRESSMSGBOXES /NORESTART /CLOSEAPPLICATIONS".to_string();
        if relaunch_admin {
            args.push_str(" /relaunchadmin=1");
        }
        let params = wide(args.as_ref());
        const SW_SHOWNORMAL: i32 = 1;
        // 用 ShellExecute 而不是 CreateProcess，这样没提升权限时会弹出 UAC。
        let rc = unsafe {
            ShellExecuteW(
                0,
                op.as_ptr(),
                file.as_ptr(),
                params.as_ptr(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        if rc <= 32 {
            bail!("启动安装程序失败（错误码 {rc}，可能取消了管理员授权）");
        }
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (installer, relaunch_admin);
        bail!("当前平台暂不支持自动安装更新")
    }
}

/// 当前可执行文件是否从标准安装位置运行：
/// - Windows：`Program Files`
/// - macOS：`/Applications` 或 `~/Applications` 下的 `.app` 包
pub fn is_installed_copy() -> bool {
    #[cfg(target_os = "windows")]
    {
        let Ok(exe) = std::env::current_exe() else {
            return false;
        };
        let exe = exe.to_string_lossy().to_lowercase();
        ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"]
            .iter()
            .filter_map(|k| std::env::var(k).ok())
            .any(|dir| exe.starts_with(&dir.to_lowercase()))
    }
    #[cfg(target_os = "macos")]
    {
        let Ok(exe) = std::env::current_exe() else {
            return false;
        };
        let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
            return false;
        };
        resolve_macos_update_target(&exe, &home, Path::new("/Applications")).is_some()
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        false
    }
}

#[cfg(any(target_os = "macos", test))]
const MACOS_APP_BUNDLE_NAME: &str = "GameAccel.app";
#[cfg(any(target_os = "macos", test))]
const MACOS_APP_EXECUTABLE_REL: &str = "Contents/MacOS/game-accel";
#[cfg(any(target_os = "macos", test))]
const MACOS_APP_INFO_PLIST_REL: &str = "Contents/Info.plist";

/// 只有当前程序位于 `/Applications` 或 `~/Applications` 下的正规 `.app` 包里时，
/// 才允许原地原子替换；开发态裸二进制、DMG/下载目录或 AppTranslocation 返回 `None`。
#[cfg(any(target_os = "macos", test))]
fn resolve_macos_update_target(
    executable: &Path,
    home: &Path,
    system_applications: &Path,
) -> Option<PathBuf> {
    match macos_launch_guard::evaluate_install_location_with_roots(
        executable,
        home,
        system_applications,
    ) {
        macos_launch_guard::LaunchLocation::Allowed => {
            macos_launch_guard::find_app_bundle(executable)
        }
        macos_launch_guard::LaunchLocation::NotInBundle
        | macos_launch_guard::LaunchLocation::Movable { .. }
        | macos_launch_guard::LaunchLocation::Translocated => None,
    }
}

#[cfg(any(target_os = "macos", test))]
fn validate_app_bundle_dir(bundle: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(bundle)
        .with_context(|| format!("安装镜像中缺少 {}", bundle.display()))?;
    ensure!(
        !meta.file_type().is_symlink() && meta.is_dir(),
        "新版本应用包不是普通目录"
    );
    let exe = bundle.join(MACOS_APP_EXECUTABLE_REL);
    let exe_meta = std::fs::symlink_metadata(&exe).context("新版本应用包缺少主可执行文件")?;
    ensure!(
        !exe_meta.file_type().is_symlink() && exe_meta.is_file(),
        "新版本主可执行文件类型无效"
    );
    let plist = bundle.join(MACOS_APP_INFO_PLIST_REL);
    let plist_meta = std::fs::symlink_metadata(&plist).context("新版本应用包缺少 Info.plist")?;
    ensure!(
        !plist_meta.file_type().is_symlink() && plist_meta.is_file(),
        "新版本 Info.plist 类型无效"
    );
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// 生成用于无写权限 `/Applications` 目录的提权原子替换脚本：
/// 在 root 下重新拷贝到目标同级目录、二次校验主程序 SHA-256，再原子替换并回滚保护。
#[cfg(any(target_os = "macos", test))]
fn build_macos_privileged_swap_script(
    staged_app: &Path,
    destination: &Path,
    binary_sha256: &str,
) -> Result<String> {
    ensure!(
        binary_sha256.len() == 64 && binary_sha256.bytes().all(|b| b.is_ascii_hexdigit()),
        "应用包主程序 SHA-256 摘要无效"
    );
    let src = staged_app
        .to_str()
        .filter(|s| !s.is_empty())
        .context("暂存应用包路径不是有效的 UTF-8")?;
    let dest = destination
        .to_str()
        .filter(|s| !s.is_empty())
        .context("目标应用包路径不是有效的 UTF-8")?;
    let staging = macos_launch_guard::sibling_swap_path(destination, "updating");
    let backup = macos_launch_guard::sibling_swap_path(destination, "backup");
    let staging_str = staging.to_str().context("暂存交换路径不是有效的 UTF-8")?;
    let backup_str = backup.to_str().context("备份交换路径不是有效的 UTF-8")?;
    let digest = binary_sha256.to_ascii_lowercase();

    Ok(format!(
        "set -eu; umask 022; \
         staging=''; \
         trap 'if [ -n \"$staging\" ]; then /bin/rm -rf \"$staging\"; fi' EXIT; \
         if [ -L {dest} ]; then exit 1; fi; \
         if [ -L {src} ] || [ ! -d {src} ]; then exit 1; fi; \
         staging={staging}; \
         backup={backup}; \
         /bin/rm -rf \"$staging\" \"$backup\"; \
         /usr/bin/ditto {src} \"$staging\"; \
         actual=$(/usr/bin/shasum -a 256 \"$staging/{exe_rel}\"); \
         test \"${{actual%% *}}\" = {digest}; \
         /usr/bin/xattr -dr com.apple.quarantine \"$staging\" >/dev/null 2>&1 || true; \
         had_dest=0; \
         if [ -e {dest} ]; then /bin/mv {dest} \"$backup\"; had_dest=1; fi; \
         if ! /bin/mv \"$staging\" {dest}; then \
             if [ \"$had_dest\" -eq 1 ] && [ -e \"$backup\" ]; then /bin/mv \"$backup\" {dest} || true; fi; \
             exit 1; \
         fi; \
         staging=''; \
         if [ \"$had_dest\" -eq 1 ]; then /bin/rm -rf \"$backup\"; fi; \
         /usr/bin/touch {dest} || true",
        src = shell_quote(src),
        dest = shell_quote(dest),
        staging = shell_quote(staging_str),
        backup = shell_quote(backup_str),
        exe_rel = MACOS_APP_EXECUTABLE_REL,
        digest = shell_quote(&digest),
    ))
}

#[cfg(target_os = "macos")]
mod macos_impl {
    use super::*;
    use std::fs::File;
    use std::io::Read;
    use std::os::unix::fs::DirBuilderExt;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};

    const AUTH_SCRIPT: &str = "on run argv
    do shell script (item 1 of argv) with administrator privileges
end run";

    pub enum MacosUpdateOutcome {
        /// 目标 `.app` 已原子替换完成，主线程释放单实例锁后即可拉起新版本并退出。
        ReadyToRelaunch {
            app_path: PathBuf,
            backup_path: Option<PathBuf>,
            dmg_path: PathBuf,
        },
        /// 非标准应用程序目录运行（如 `cargo run` 或隔离路径），已打开校验好的 DMG 供手动拖入。
        OpenedDmg,
    }

    pub(super) struct MountedDmg {
        pub(super) mount_point: PathBuf,
    }

    impl MountedDmg {
        pub(super) fn attach(dmg_path: &Path) -> Result<Self> {
            let mount_point = create_private_temp_dir("game-accel-dmg")?;
            let output = Command::new("/usr/bin/hdiutil")
                .args(["attach", "-nobrowse", "-readonly", "-mountpoint"])
                .arg(&mount_point)
                .arg(dmg_path)
                .stdin(Stdio::null())
                .output()
                .context("调用 hdiutil 挂载安装镜像失败")?;
            if !output.status.success() {
                let _ = std::fs::remove_dir(&mount_point);
                let stderr = String::from_utf8_lossy(&output.stderr);
                let stdout = String::from_utf8_lossy(&output.stdout);
                let detail = if !stderr.trim().is_empty() {
                    stderr.trim()
                } else {
                    stdout.trim()
                };
                bail!("挂载安装镜像失败：{detail}");
            }
            log_line(
                "INFO",
                &format!("macOS 更新：已挂载镜像 {}", mount_point.display()),
            );
            Ok(Self { mount_point })
        }
    }

    impl Drop for MountedDmg {
        fn drop(&mut self) {
            let detached = Command::new("/usr/bin/hdiutil")
                .arg("detach")
                .arg(&self.mount_point)
                .arg("-quiet")
                .stdin(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if !detached {
                let _ = Command::new("/usr/bin/hdiutil")
                    .arg("detach")
                    .arg(&self.mount_point)
                    .args(["-force", "-quiet"])
                    .stdin(Stdio::null())
                    .status();
            }
            let _ = std::fs::remove_dir(&self.mount_point);
        }
    }

    struct TempDirGuard(PathBuf);

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = macos_launch_guard::remove_existing_target(&self.0);
        }
    }

    fn create_private_temp_dir(prefix: &str) -> Result<PathBuf> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir();
        for _ in 0..32 {
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("{prefix}-{}-{seq}", std::process::id()));
            match std::fs::DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => return Ok(candidate),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e).context("创建临时更新目录失败"),
            }
        }
        bail!("无法创建唯一的临时更新目录")
    }

    fn copy_bundle_with_ditto(src: &Path, dst: &Path) -> Result<()> {
        let output = Command::new("/usr/bin/ditto")
            .arg(src)
            .arg(dst)
            .stdin(Stdio::null())
            .output()
            .context("调用 ditto 复制新版本应用包失败")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("复制新版本应用包失败：{}", stderr.trim());
        }
        let _ = Command::new("/usr/bin/xattr")
            .args(["-dr", "com.apple.quarantine"])
            .arg(dst)
            .stdin(Stdio::null())
            .output();
        Ok(())
    }

    fn verify_codesign(bundle: &Path) -> Result<()> {
        let output = Command::new("/usr/bin/codesign")
            .args(["--verify", "--strict"])
            .arg(bundle)
            .stdin(Stdio::null())
            .output()
            .context("调用 codesign 校验应用包失败")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("新版本应用包完整性校验失败：{}", stderr.trim());
        }
        Ok(())
    }

    fn file_sha256_hex(path: &Path) -> Result<String> {
        let mut file = File::open(path).context("读取新版本主可执行文件失败")?;
        let mut hasher = ring::digest::Context::new(&ring::digest::SHA256);
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = file.read(&mut buf).context("计算新版本主程序校验值失败")?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Ok(hex(hasher.finish().as_ref()))
    }

    fn swap_with_admin_privileges(source_app: &Path, target_bundle: &Path) -> Result<()> {
        let stage_root = TempDirGuard(create_private_temp_dir("game-accel-stage")?);
        let staged_app = stage_root.0.join(MACOS_APP_BUNDLE_NAME);
        copy_bundle_with_ditto(source_app, &staged_app)?;
        validate_app_bundle_dir(&staged_app)?;
        verify_codesign(&staged_app)?;
        let binary_sha256 = file_sha256_hex(&staged_app.join(MACOS_APP_EXECUTABLE_REL))?;
        let script =
            build_macos_privileged_swap_script(&staged_app, target_bundle, &binary_sha256)?;

        log_line(
            "INFO",
            &format!(
                "macOS 更新：目标目录需要管理员权限，请求授权替换 {}",
                target_bundle.display()
            ),
        );
        let output = Command::new("/usr/bin/osascript")
            .args(["-e", AUTH_SCRIPT, &script])
            .stdin(Stdio::null())
            .output()
            .context("调用 macOS 管理员授权失败")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("-128") {
                bail!("已取消管理员授权，未更改当前版本");
            }
            bail!("管理员替换应用包失败：{}", stderr.trim());
        }
        Ok(())
    }

    pub fn install_macos_dmg(dmg_path: &Path) -> Result<MacosUpdateOutcome> {
        let exe = std::env::current_exe().context("无法获取当前可执行文件路径")?;
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .context("无法读取用户主目录 HOME")?;
        let Some(target_bundle) =
            resolve_macos_update_target(&exe, &home, Path::new("/Applications"))
        else {
            log_line(
                "INFO",
                &format!(
                    "macOS 更新：当前未从标准应用程序目录运行（{}），直接打开镜像",
                    exe.display()
                ),
            );
            let output = Command::new("/usr/bin/open")
                .arg(dmg_path)
                .stdin(Stdio::null())
                .output()
                .context("打开安装镜像失败")?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                bail!("打开安装镜像失败：{}", stderr.trim());
            }
            return Ok(MacosUpdateOutcome::OpenedDmg);
        };

        let mounted = MountedDmg::attach(dmg_path)?;
        let source_app = mounted.mount_point.join(MACOS_APP_BUNDLE_NAME);
        validate_app_bundle_dir(&source_app)?;
        verify_codesign(&source_app)?;

        let parent = target_bundle
            .parent()
            .context("无法确定当前应用包所在目录")?;
        if macos_launch_guard::dir_is_writable(parent) {
            let staging = macos_launch_guard::sibling_swap_path(&target_bundle, "updating");
            let backup = macos_launch_guard::sibling_swap_path(&target_bundle, "backup");
            let _ = macos_launch_guard::remove_existing_target(&staging);
            let _ = macos_launch_guard::remove_existing_target(&backup);

            if let Err(err) = copy_bundle_with_ditto(&source_app, &staging)
                .and_then(|()| validate_app_bundle_dir(&staging))
                .and_then(|()| verify_codesign(&staging))
            {
                let _ = macos_launch_guard::remove_existing_target(&staging);
                return Err(err);
            }

            match macos_launch_guard::activate_staged_bundle(&staging, &target_bundle, &backup) {
                Ok(backup_path) => {
                    let _ = Command::new("/usr/bin/touch")
                        .arg(&target_bundle)
                        .stdin(Stdio::null())
                        .status();
                    drop(mounted);
                    log_line(
                        "INFO",
                        &format!("macOS 更新：已原子替换 {}", target_bundle.display()),
                    );
                    return Ok(MacosUpdateOutcome::ReadyToRelaunch {
                        app_path: target_bundle,
                        backup_path,
                        dmg_path: dmg_path.to_path_buf(),
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                    let _ = macos_launch_guard::remove_existing_target(&staging);
                    log_line("INFO", "macOS 更新：直接替换被权限拒绝，改走管理员授权替换");
                }
                Err(err) => {
                    let _ = macos_launch_guard::remove_existing_target(&staging);
                    return Err(err).context("替换当前应用包失败");
                }
            }
        }

        swap_with_admin_privileges(&source_app, &target_bundle)?;
        drop(mounted);
        log_line(
            "INFO",
            &format!(
                "macOS 更新：已通过管理员授权替换 {}",
                target_bundle.display()
            ),
        );
        Ok(MacosUpdateOutcome::ReadyToRelaunch {
            app_path: target_bundle,
            backup_path: None,
            dmg_path: dmg_path.to_path_buf(),
        })
    }

    pub fn relaunch_macos_app(app_path: &Path) -> Result<()> {
        let output = Command::new("/usr/bin/open")
            .arg("-n")
            .arg(app_path)
            .args(["--args", "--replace-instance"])
            .stdin(Stdio::null())
            .output()
            .context("启动新版本应用失败")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("启动新版本应用失败：{}", stderr.trim());
        }
        Ok(())
    }

    pub fn rollback_macos_backup(app_path: &Path, backup_path: &Path) {
        let failed = macos_launch_guard::sibling_swap_path(app_path, "failed");
        let _ = macos_launch_guard::remove_existing_target(&failed);
        if std::fs::rename(app_path, &failed).is_ok() {
            if std::fs::rename(backup_path, app_path).is_ok() {
                let _ = macos_launch_guard::remove_existing_target(&failed);
                log_line("WARN", "macOS 更新：重启新版本失败，已回滚到旧版本");
            } else {
                let _ = std::fs::rename(&failed, app_path);
            }
        }
    }

    pub fn cleanup_macos_update_artifacts(backup_path: Option<&Path>, dmg_path: &Path) {
        if let Some(backup) = backup_path {
            let _ = macos_launch_guard::remove_existing_target(backup);
        }
        let _ = std::fs::remove_file(dmg_path);
    }
}

#[cfg(target_os = "macos")]
pub use macos_impl::{
    MacosUpdateOutcome, cleanup_macos_update_artifacts, install_macos_dmg, relaunch_macos_app,
    rollback_macos_backup,
};

pub fn open_url(url: &str) {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let _ = std::process::Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", url])
            .creation_flags(0x0800_0000)
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        // macOS 没有 rundll32，交给 open(1) 用默认浏览器打开。
        match std::process::Command::new("open").arg(url).spawn() {
            Ok(_) => log_line("INFO", &format!("macOS 已用默认浏览器打开链接: {url}")),
            Err(e) => log_line("WARN", &format!("打开链接失败: {e}")),
        }
    }
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
}

/// 从 `releases/latest` 重定向的 `Location` URL 里抽出发布标签，例如
/// `https://github.com/owner/repo/releases/tag/v0.2.4` 得到 `Some("v0.2.4")`。
fn parse_tag_from_location(location: &str) -> Option<String> {
    let rest = location.split_once("/releases/tag/")?.1;
    let tag = rest.split(['?', '#', '/']).next().unwrap_or("").trim();
    (!tag.is_empty()).then(|| tag.to_string())
}

/// 在 `SHA256SUMS.txt` 里找第一条文件名以 `suffix` 结尾的 `(文件名, sha256)`。
fn find_asset_in_sha256sums(text: &str, suffix: &str) -> Option<(String, String)> {
    text.lines().find_map(|line| {
        let mut parts = line.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next()?.trim_start_matches('*');
        let valid_hash = hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit());
        (valid_hash && name.ends_with(suffix)).then(|| (name.to_string(), hash.to_string()))
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 按点分数字比较版本；预发布后缀（`-beta`）忽略。
fn is_newer(candidate: &str, current: &str) -> bool {
    fn parts(v: &str) -> Vec<u64> {
        v.split(['-', '+'])
            .next()
            .unwrap_or("")
            .split('.')
            .map(|p| p.parse().unwrap_or(0))
            .collect()
    }
    let (mut a, mut b) = (parts(candidate), parts(current));
    let n = a.len().max(b.len());
    a.resize(n, 0);
    b.resize(n, 0);
    a > b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_compare() {
        assert!(is_newer("0.2.3", "0.2.2"));
        assert!(is_newer("0.10.0", "0.9.9"));
        assert!(is_newer("1.0", "0.9.9"));
        assert!(!is_newer("0.2.2", "0.2.2"));
        assert!(!is_newer("0.2.1", "0.2.2"));
        assert!(!is_newer("0.2.2-beta", "0.2.2"));
    }

    #[test]
    fn sums_parsing() {
        let h = "a".repeat(64);
        let text = format!(
            "{h}  game-accel-v0.2.3-windows-x64-setup.exe\n\
             {h}  GameAccel-0.4.21-macOS-arm64-network.dmg\n\
             {h} *other.zip\n"
        );
        assert_eq!(
            find_asset_in_sha256sums(&text, "-windows-x64-setup.exe"),
            Some(("game-accel-v0.2.3-windows-x64-setup.exe".into(), h.clone()))
        );
        assert_eq!(
            find_asset_in_sha256sums(&text, "-macOS-arm64-network.dmg"),
            Some(("GameAccel-0.4.21-macOS-arm64-network.dmg".into(), h.clone()))
        );
        assert_eq!(
            find_asset_in_sha256sums(&text, ".zip"),
            Some(("other.zip".into(), h))
        );
        assert_eq!(find_asset_in_sha256sums(&text, ".msi"), None);
    }

    #[test]
    fn platform_asset_spec_selects_supported_targets() {
        assert_eq!(
            platform_asset_spec("windows", "x86_64").map(|(s, _)| s),
            Some("-windows-x64-setup.exe")
        );
        assert_eq!(
            platform_asset_spec("macos", "aarch64").map(|(s, _)| s),
            Some("-macOS-arm64-network.dmg")
        );
        assert_eq!(platform_asset_spec("macos", "x86_64"), None);
        assert_eq!(platform_asset_spec("linux", "x86_64"), None);
    }

    #[test]
    fn macos_update_target_only_allows_installed_app_bundles() {
        let root = std::env::temp_dir().join(format!("ga-upd-target-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        let sys_apps = root.join("Applications");
        let user_apps = home.join("Applications");
        let downloads = home.join("Downloads");

        let make_exe = |bundle: &Path| {
            let exe = bundle.join(MACOS_APP_EXECUTABLE_REL);
            std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
            std::fs::write(&exe, b"bin").unwrap();
            exe
        };

        let sys_bundle = sys_apps.join(MACOS_APP_BUNDLE_NAME);
        let usr_bundle = user_apps.join(MACOS_APP_BUNDLE_NAME);
        let dl_bundle = downloads.join(MACOS_APP_BUNDLE_NAME);

        let sys_exe = make_exe(&sys_bundle);
        let usr_exe = make_exe(&usr_bundle);
        let dl_exe = make_exe(&dl_bundle);

        assert_eq!(
            resolve_macos_update_target(&sys_exe, &home, &sys_apps),
            Some(std::fs::canonicalize(&sys_bundle).unwrap())
        );
        assert_eq!(
            resolve_macos_update_target(&usr_exe, &home, &sys_apps),
            Some(std::fs::canonicalize(&usr_bundle).unwrap())
        );
        assert_eq!(resolve_macos_update_target(&dl_exe, &home, &sys_apps), None);
        assert_eq!(
            resolve_macos_update_target(
                Path::new("/Users/dev/target/debug/game-accel"),
                &home,
                &sys_apps
            ),
            None
        );
        assert_eq!(
            resolve_macos_update_target(
                Path::new(
                    "/private/var/folders/x/AppTranslocation/1/d/GameAccel.app/Contents/MacOS/game-accel"
                ),
                &home,
                &sys_apps
            ),
            None
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn validate_app_bundle_requires_regular_dir_executable_and_plist() {
        let root = std::env::temp_dir().join(format!("ga-upd-bundle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let bundle = root.join(MACOS_APP_BUNDLE_NAME);
        let exe = bundle.join(MACOS_APP_EXECUTABLE_REL);
        let plist = bundle.join(MACOS_APP_INFO_PLIST_REL);

        assert!(validate_app_bundle_dir(&bundle).is_err());
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        std::fs::write(&exe, b"bin").unwrap();
        // 缺少 Info.plist
        assert!(validate_app_bundle_dir(&bundle).is_err());
        std::fs::write(&plist, b"<plist/>").unwrap();
        assert!(validate_app_bundle_dir(&bundle).is_ok());

        #[cfg(unix)]
        {
            let link = root.join("Link.app");
            std::os::unix::fs::symlink(&bundle, &link).unwrap();
            assert!(validate_app_bundle_dir(&link).is_err());
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn privileged_swap_script_verifies_sha256_quotes_paths_and_rolls_back() {
        let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let src = Path::new("/tmp/stage/Game's Accel.app");
        let dest = Path::new("/Applications/Game's Accel.app");
        let script = build_macos_privileged_swap_script(src, dest, digest).unwrap();

        assert!(script.contains("'/tmp/stage/Game'\\''s Accel.app'"));
        assert!(script.contains("'/Applications/Game'\\''s Accel.app'"));
        assert!(script.contains("/usr/bin/ditto"));
        assert!(script.contains("/usr/bin/shasum -a 256"));
        assert!(script.contains(digest));
        assert!(script.contains("com.apple.quarantine"));
        assert!(script.contains("if ! /bin/mv \"$staging\""));
        assert!(script.contains("/bin/mv \"$backup\""));
        assert!(script.contains("/bin/rm -rf \"$backup\""));

        assert!(build_macos_privileged_swap_script(src, dest, "short").is_err());
        assert!(
            build_macos_privileged_swap_script(
                src,
                dest,
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd;id"
            )
            .is_err()
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_mounted_dmg_attaches_validates_and_detaches_on_drop() {
        let root = std::env::temp_dir().join(format!("ga-upd-dmg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let src_dir = root.join("image");
        let app = src_dir.join(MACOS_APP_BUNDLE_NAME);
        std::fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
        std::fs::write(app.join(MACOS_APP_EXECUTABLE_REL), b"fake-bin").unwrap();
        std::fs::write(app.join(MACOS_APP_INFO_PLIST_REL), b"<plist/>").unwrap();

        let dmg = root.join("test.dmg");
        let status = std::process::Command::new("/usr/bin/hdiutil")
            .args(["create", "-srcfolder"])
            .arg(&src_dir)
            .args(["-volname", "GameAccelTest", "-format", "UDZO"])
            .arg(&dmg)
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        assert!(
            status.status.success(),
            "hdiutil create failed: {}",
            String::from_utf8_lossy(&status.stderr)
        );

        let mount_point = {
            let mounted = macos_impl::MountedDmg::attach(&dmg).unwrap();
            let mounted_app = mounted.mount_point.join(MACOS_APP_BUNDLE_NAME);
            assert!(validate_app_bundle_dir(&mounted_app).is_ok());
            mounted.mount_point.clone()
        };
        assert!(
            !mount_point.exists(),
            "MountedDmg drop should detach and remove mount directory"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn redirect_tag_parsing() {
        assert_eq!(
            parse_tag_from_location(
                "https://github.com/xuanjinya168/game-accel-rs/releases/tag/v0.2.4"
            ),
            Some("v0.2.4".into())
        );
        assert_eq!(
            parse_tag_from_location("/xuanjinya168/game-accel-rs/releases/tag/v1.0.0?foo=1"),
            Some("v1.0.0".into())
        );
        assert_eq!(
            parse_tag_from_location("https://github.com/xuanjinya168/game-accel-rs/releases"),
            None
        );
    }
}
