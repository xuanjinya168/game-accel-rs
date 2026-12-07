use crate::storage::config_dir;
use chrono::Local;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::Mutex;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;

static LOG_LOCK: Mutex<()> = Mutex::new(());

const APP_LOG_ROTATE_BYTES: u64 = 5 * 1024 * 1024;

pub fn log_file_path() -> PathBuf {
    config_dir().join("logs").join("app.log")
}

fn rotate_if_oversized(path: &std::path::Path) {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_file()
        && meta.len() > APP_LOG_ROTATE_BYTES
    {
        let old = path.with_extension("log.old");
        let _ = fs::rename(path, old);
    }
}

fn open_log_append(path: &std::path::Path) -> io::Result<fs::File> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn append_formatted_line(level: &str, msg: &str) {
    let _guard = LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = log_file_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    rotate_if_oversized(&path);
    if let Ok(mut file) = open_log_append(&path) {
        let ts = Local::now().format("%Y-%m-%d %H:%M:%S%.3f");
        let _ = writeln!(file, "[{ts}] [{level}] {msg}");
        let _ = file.flush();
    }
}

/// 把 `client`、`protocol`、`quinn` 和 `netstack_smoltcp` 的 `tracing::warn!` / `tracing::error!`
/// 事件原子地收进 `app.log`，用 `LOG_LOCK` 保护。
struct AppLogMakeWriter;

struct AppLogEventWriter(Vec<u8>);

impl<'a> MakeWriter<'a> for AppLogMakeWriter {
    type Writer = AppLogEventWriter;

    fn make_writer(&'a self) -> Self::Writer {
        AppLogEventWriter(Vec::with_capacity(160))
    }
}

impl Write for AppLogEventWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for AppLogEventWriter {
    fn drop(&mut self) {
        if self.0.is_empty() {
            return;
        }
        let text = String::from_utf8_lossy(&self.0);
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return;
        }
        append_formatted_line("TRACE", trimmed);
    }
}

/// 初始化持久的磁盘日志，并装上全局 panic 钩子，
/// 这样任何崩溃或错误都会记进 `%APPDATA%\game-accel\logs\app.log`。
pub fn init_logger() {
    let path = log_file_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    rotate_if_oversized(&path);

    // 把 client、protocol、netstack 的 `tracing` 警告和错误收进 `app.log`
    // （默认 `warn`，避免和经 `log_tx` 打出的面向用户的 `INFO` 重复）。
    // macOS 还在真机上验证，所以特权网络栈默认保留 `debug` 事件；`RUST_LOG` 会覆盖这两个默认。
    let default_filter = if cfg!(target_os = "macos") {
        "warn,client::macos_network=debug"
    } else {
        "warn"
    };
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(AppLogMakeWriter)
        .with_ansi(false)
        .without_time()
        .with_target(true)
        .try_init();

    log_line("INFO", "========== GameAccel 启动 ==========");

    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown".to_string());
        let msg = info
            .payload()
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| info.payload().downcast_ref::<String>().map(|s| s.as_str()))
            .unwrap_or("unknown panic payload");
        log_line("PANIC", &format!("at {location}: {msg}"));
        default_hook(info);
    }));
}

pub fn log_line(level: &str, msg: &str) {
    append_formatted_line(level, msg);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotate_if_oversized_moves_large_log_to_single_backup() {
        let dir = std::env::temp_dir().join(format!("ga-gui-log-rotate-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("app.log");
        let old = dir.join("app.log.old");

        fs::write(&path, vec![b'a'; 1024]).unwrap();
        rotate_if_oversized(&path);
        assert!(path.exists());
        assert!(!old.exists());

        fs::write(&path, vec![b'b'; (APP_LOG_ROTATE_BYTES + 1) as usize]).unwrap();
        rotate_if_oversized(&path);
        assert!(!path.exists());
        assert_eq!(fs::metadata(&old).unwrap().len(), APP_LOG_ROTATE_BYTES + 1);

        let _ = fs::remove_dir_all(&dir);
    }
}
