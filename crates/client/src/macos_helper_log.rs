//! 给特权 macOS 网络进程写文件日志，包括 `--macos-network-helper`、
//! `--macos-network-service` 和 `--macos-network-restore`。
//! 这些进程在 GUI 日志器存在之前就跑了，而且它们的标准输出和标准错误会被丢掉
//! （一次性助手进 `/dev/null`，常驻守护进程用 `launchd` 的默认），没有这个模块的话，
//! 在真机 Mac 上每一次特权失败都看不见。事件追加到恢复日志旁边一个 root 拥有的文件里，并按大小轮转。
//! 写端在所有平台的 `cfg(test)` 下都会编译，所以 Windows 上也能单测；
//! 只有 `init` 和固定路径是 macOS 专用的。

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tracing_subscriber::fmt::MakeWriter;

/// 特权 macOS 网络进程把 `tracing` 事件追加到的文件。
#[cfg(target_os = "macos")]
pub(crate) const HELPER_LOG_PATH: &str = "/private/var/db/gameaccel-network/helper.log";

/// 超过这么多字节就轮转，免得长期运行的常驻守护进程把磁盘写满。
const ROTATE_AFTER_BYTES: u64 = 4 * 1024 * 1024;

/// 系统代理字典里不能写进日志的字段。macOS 会把 HTTP/HTTPS/SOCKS 密码放在这些键上。
pub(crate) fn redact_logged_setting(key: &str, value: impl AsRef<str>) -> String {
    if is_sensitive_setting_key(key) {
        "<redacted>".to_string()
    } else {
        value.as_ref().to_string()
    }
}

pub(crate) fn is_sensitive_setting_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    ["password", "secret", "token", "passphrase"]
        .iter()
        .any(|part| key.contains(part))
}

static LOG_LOCK: Mutex<()> = Mutex::new(());

/// 把完整的 `tracing` 事件追加到一个文件，长过 `rotate_after` 就轮转。
struct RotatingFileWriter {
    path: PathBuf,
    rotate_after: u64,
}

impl RotatingFileWriter {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            rotate_after: ROTATE_AFTER_BYTES,
        }
    }

    #[cfg(test)]
    fn with_rotate_after(path: PathBuf, rotate_after: u64) -> Self {
        Self { path, rotate_after }
    }

    /// 创建父目录和日志文件，并把过大的上一份日志轮转掉。
    fn prepare(&self) -> io::Result<()> {
        if let Some(parent) = self.path.parent() {
            create_private_dir(parent)?;
        }
        rotate_if_oversized(&self.path, self.rotate_after);
        open_append(&self.path).map(drop)
    }
}

struct EventWriter {
    path: PathBuf,
    rotate_after: u64,
    buffer: Vec<u8>,
}

impl<'a> MakeWriter<'a> for RotatingFileWriter {
    type Writer = EventWriter;

    fn make_writer(&'a self) -> Self::Writer {
        EventWriter {
            path: self.path.clone(),
            rotate_after: self.rotate_after,
            buffer: Vec::with_capacity(256),
        }
    }
}

impl Write for EventWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.buffer.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for EventWriter {
    fn drop(&mut self) {
        if self.buffer.is_empty() {
            return;
        }
        let text = String::from_utf8_lossy(&self.buffer);
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return;
        }
        let _guard = LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        rotate_if_oversized(&self.path, self.rotate_after);
        if let Ok(mut file) = open_append(&self.path) {
            let _ = writeln!(file, "{trimmed}");
            let _ = file.flush();
        }
    }
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "helper log directory must be a regular directory",
        ));
    }
    // 正式路径下要求和 State::lock 一致的权限约束（单测使用普通临时目录时不强求 root）。
    #[cfg(target_os = "macos")]
    if path == Path::new(HELPER_LOG_PATH).parent().unwrap_or(path)
        && (meta.uid() != 0 || meta.mode() & 0o077 != 0)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "helper log directory ownership or mode is invalid",
        ));
    }
    #[cfg(not(target_os = "macos"))]
    let _ = meta.uid();
    Ok(())
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)
}

fn open_append(path: &Path) -> io::Result<fs::File> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
        #[cfg(target_os = "macos")]
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    options.open(path)
}

fn rotate_if_oversized(path: &Path, rotate_after: u64) {
    if fs::symlink_metadata(path)
        .is_ok_and(|meta| meta.file_type().is_file() && meta.len() > rotate_after)
    {
        let _ = fs::rename(path, path.with_extension("log.old"));
    }
}

/// 给特权 macOS 网络进程装上文件订阅者和 panic 钩子。
/// `role` 标明入口（`helper`、`service`、`restore`）。这里从不失败：日志文件打不开时，
/// 订阅者退回标准错误，进程继续跑。重复调用（常驻服务会先恢复残留）保留第一个订阅者。
#[cfg(target_os = "macos")]
pub(crate) fn init(role: &str) {
    use std::sync::Once;
    use tracing_subscriber::EnvFilter;

    static SUBSCRIBER: Once = Once::new();
    SUBSCRIBER.call_once(|| {
        let filter = EnvFilter::try_from_env("GAMEACCEL_HELPER_LOG")
            .or_else(|_| EnvFilter::try_from_default_env())
            .unwrap_or_else(|_| EnvFilter::new("debug"));
        let writer = RotatingFileWriter::new(PathBuf::from(HELPER_LOG_PATH));
        let prepared = writer.prepare();
        match prepared {
            Ok(()) => {
                let _ = tracing_subscriber::fmt()
                    .with_env_filter(filter)
                    .with_writer(writer)
                    .with_ansi(false)
                    .try_init();
            }
            Err(error) => {
                let _ = tracing_subscriber::fmt()
                    .with_env_filter(filter)
                    .with_ansi(false)
                    .try_init();
                tracing::warn!(
                    %error,
                    path = HELPER_LOG_PATH,
                    "特权网络进程：无法写入日志文件，已回退到标准错误"
                );
            }
        }
        let default_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            tracing::error!("特权网络进程 panic: {info}");
            default_hook(info);
        }));
    });
    tracing::info!(
        role,
        pid = std::process::id(),
        log = HELPER_LOG_PATH,
        "特权网络进程：日志已启动"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing::subscriber::with_default;

    fn temp_log(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ga-helper-log-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.join("helper.log")
    }

    #[test]
    fn events_are_appended_to_the_log_file() {
        let path = temp_log("append");
        let writer = RotatingFileWriter::new(path.clone());
        writer.prepare().unwrap();

        let subscriber = tracing_subscriber::fmt()
            .with_writer(writer)
            .with_ansi(false)
            .finish();
        with_default(subscriber, || {
            tracing::info!(probe = 42, "privileged probe event");
        });

        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("privileged probe event"), "{text}");
        assert!(text.contains("probe=42"), "{text}");
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn proxy_secrets_are_redacted_before_logging() {
        assert_eq!(
            redact_logged_setting("HTTPProxyPassword", "super-secret"),
            "<redacted>"
        );
        assert_eq!(
            redact_logged_setting("SOCKSPassword", "socks-secret"),
            "<redacted>"
        );
        assert_eq!(redact_logged_setting("HTTPPort", "7890"), "7890");
    }

    #[test]
    fn oversized_logs_are_rotated_to_a_single_backup() {
        let path = temp_log("rotate");
        fs::write(&path, vec![b'x'; 128]).unwrap();

        let writer = RotatingFileWriter::with_rotate_after(path.clone(), 64);
        writer.prepare().unwrap();

        // `prepare` 轮转之后会重新打开日志，所以新文件是空的。
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);
        let backup = path.with_extension("log.old");
        assert_eq!(fs::metadata(&backup).unwrap().len(), 128);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
