//! Single-instance guard and window-wake IPC for the GameAccel desktop GUI.
//!
//! - **Windows**: uses a session-local Win32 mutex (`Local\GameAccel.SingleInstance.v1`) to
//!   detect an already running instance (including across normal/elevated integrity levels via
//!   `ERROR_ALREADY_EXISTS` / `ERROR_ACCESS_DENIED`), paired with a loopback TCP endpoint and a
//!   per-run random token stored in the user's config directory so a second launch can wake the
//!   existing window without hitting named-pipe DACL mismatches.
//! - **Unix / macOS**: uses a `0600` Unix domain socket in the user's config directory (falling
//!   back to the temp directory if the path would exceed `sun_path`), cleaning up stale socket
//!   files left behind by a crash.

use crate::logger;
use crate::storage;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
#[cfg(any(target_os = "windows", test))]
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WakeCommand {
    Show,
    ShowAndConnect,
}

impl WakeCommand {
    fn as_wire(self) -> &'static str {
        match self {
            Self::Show => "WAKE",
            Self::ShowAndConnect => "WAKE_CONNECT",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "WAKE" => Some(Self::Show),
            "WAKE_CONNECT" => Some(Self::ShowAndConnect),
            _ => None,
        }
    }
}

pub(crate) enum AcquireOutcome {
    Primary(InstanceGuard),
    NotifiedExisting,
}

type WakeCallback = Box<dyn Fn(WakeCommand) + Send + Sync + 'static>;

#[derive(Default)]
struct WakeSink {
    callback: Option<WakeCallback>,
    pending: Option<WakeCommand>,
}

impl WakeSink {
    fn dispatch(&mut self, cmd: WakeCommand) {
        if let Some(cb) = &self.callback {
            cb(cmd);
        } else {
            // Upgrade Show -> ShowAndConnect if a second wake arrives before UI attaches.
            self.pending = Some(match (self.pending, cmd) {
                (Some(WakeCommand::ShowAndConnect), _) | (_, WakeCommand::ShowAndConnect) => {
                    WakeCommand::ShowAndConnect
                }
                _ => WakeCommand::Show,
            });
        }
    }

    fn attach(&mut self, cb: WakeCallback) {
        if let Some(cmd) = self.pending.take() {
            cb(cmd);
        }
        self.callback = Some(cb);
    }
}

pub(crate) struct InstanceGuard {
    sink: Arc<Mutex<WakeSink>>,
    stop: Arc<AtomicBool>,
    #[cfg(target_os = "windows")]
    inner: Option<windows_impl::GuardInner>,
    #[cfg(unix)]
    inner: Option<unix_impl::GuardInner>,
}

impl InstanceGuard {
    /// Attach the GUI wake handler once `eframe` has created `egui::Context`.
    pub(crate) fn attach<F>(&self, on_wake: F)
    where
        F: Fn(WakeCommand) + Send + Sync + 'static,
    {
        if let Ok(mut sink) = self.sink.lock() {
            sink.attach(Box::new(on_wake));
        }
    }

    /// Explicitly release the single-instance lock before spawning a replacement process
    /// (e.g. UAC elevation restart or auto-update installer).
    pub(crate) fn release(&mut self) {
        self.stop.store(true, Ordering::Release);
        #[cfg(target_os = "windows")]
        if let Some(inner) = self.inner.take() {
            inner.release();
        }
        #[cfg(unix)]
        if let Some(inner) = self.inner.take() {
            inner.release();
        }
    }
}

impl Drop for InstanceGuard {
    fn drop(&mut self) {
        self.release();
    }
}

/// Acquire the single-instance lock or wake the already-running instance.
///
/// When `replace_existing` is `true` (used during Windows UAC restart handoff), waits briefly
/// for the outgoing instance to release its lock instead of waking the dying process.
pub(crate) fn acquire(command: WakeCommand, replace_existing: bool) -> AcquireOutcome {
    #[cfg(target_os = "windows")]
    {
        windows_impl::acquire(command, replace_existing)
    }
    #[cfg(unix)]
    {
        let _ = replace_existing;
        unix_impl::acquire(command)
    }
    #[cfg(not(any(target_os = "windows", unix)))]
    {
        let _ = (command, replace_existing);
        AcquireOutcome::Primary(InstanceGuard {
            sink: Arc::new(Mutex::new(WakeSink::default())),
            stop: Arc::new(AtomicBool::new(false)),
        })
    }
}

#[cfg(any(target_os = "windows", test))]
fn format_endpoint_file(port: u16, token: &str) -> String {
    format!("{port}:{token}\n")
}

#[cfg(any(target_os = "windows", test))]
fn parse_endpoint_file(contents: &str) -> Option<(u16, String)> {
    let trimmed = contents.trim();
    let (port_str, token) = trimmed.split_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    if port == 0 || token.len() < 16 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some((port, token.to_string()))
}

#[cfg(any(target_os = "windows", test))]
fn parse_authenticated_line(line: &str, expected_token: &str) -> Option<WakeCommand> {
    let mut parts = line.split_whitespace();
    let token = parts.next()?;
    let cmd = parts.next()?;
    if parts.next().is_some() || token != expected_token {
        return None;
    }
    WakeCommand::parse(cmd)
}

#[cfg(any(target_os = "windows", test))]
fn generate_token() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0u8; 16];
    let rng = SystemRandom::new();
    if rng.fill(&mut bytes).is_err() {
        // Fallback entropy from process id + monotonic clock if OS CSPRNG ever fails.
        let pid = std::process::id().to_le_bytes();
        let nanos = Instant::now().elapsed().as_nanos().to_le_bytes();
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = pid[i % pid.len()] ^ nanos[i % nanos.len()];
        }
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(any(unix, test))]
fn choose_unix_socket_path(config_dir: &Path, temp_dir: &Path, uid: u32) -> PathBuf {
    let preferred = config_dir.join("instance.sock");
    // macOS `sockaddr_un.sun_path` is 104 bytes including NUL; leave headroom.
    if preferred.to_string_lossy().len() < 96 {
        preferred
    } else {
        temp_dir.join(format!("game-accel-{uid}.sock"))
    }
}

#[cfg(target_os = "windows")]
mod windows_impl {
    use super::*;
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::os::windows::ffi::OsStrExt;

    const MUTEX_NAME: &str = "Local\\GameAccel.SingleInstance.v1";
    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_ALREADY_EXISTS: u32 = 183;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateMutexW(
            attrs: *const std::ffi::c_void,
            initial_owner: i32,
            name: *const u16,
        ) -> isize;
        fn GetLastError() -> u32;
        fn CloseHandle(handle: isize) -> i32;
    }

    pub(super) struct GuardInner {
        mutex: isize,
        endpoint_path: PathBuf,
        port: u16,
    }

    impl GuardInner {
        pub(super) fn release(self) {
            let _ = std::fs::remove_file(&self.endpoint_path);
            let _ = TcpStream::connect_timeout(
                &SocketAddr::from(([127, 0, 0, 1], self.port)),
                Duration::from_millis(80),
            );
            if self.mutex != 0 {
                unsafe {
                    let _ = CloseHandle(self.mutex);
                }
            }
        }
    }

    fn try_create_mutex() -> Result<isize, u32> {
        let wide: Vec<u16> = std::ffi::OsStr::new(MUTEX_NAME)
            .encode_wide()
            .chain(Some(0))
            .collect();
        unsafe {
            let handle = CreateMutexW(std::ptr::null(), 0, wide.as_ptr());
            let err = GetLastError();
            if handle == 0 {
                return Err(err);
            }
            if err == ERROR_ALREADY_EXISTS {
                let _ = CloseHandle(handle);
                return Err(ERROR_ALREADY_EXISTS);
            }
            Ok(handle)
        }
    }

    fn endpoint_path() -> PathBuf {
        storage::config_dir().join("instance.endpoint")
    }

    fn notify_existing(path: &Path, command: WakeCommand) -> bool {
        let deadline = Instant::now() + Duration::from_millis(1200);
        loop {
            if let Ok(text) = std::fs::read_to_string(path)
                && let Some((port, token)) = parse_endpoint_file(&text)
                && send_wake(port, &token, command)
            {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    pub(super) fn send_wake(port: u16, token: &str, command: WakeCommand) -> bool {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(300)) else {
            return false;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(300)));
        if writeln!(stream, "{token} {}", command.as_wire()).is_err() {
            return false;
        }
        let mut resp = String::new();
        let mut reader = BufReader::new(stream);
        reader.read_line(&mut resp).is_ok() && resp.trim() == "OK"
    }

    pub(super) fn acquire(command: WakeCommand, replace_existing: bool) -> AcquireOutcome {
        let mutex = if replace_existing {
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                match try_create_mutex() {
                    Ok(h) => break h,
                    Err(ERROR_ALREADY_EXISTS | ERROR_ACCESS_DENIED)
                        if Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    Err(code) => {
                        logger::log_line(
                            "WARN",
                            &format!("单实例互斥量接管等待超时 (code={code})，继续启动"),
                        );
                        break 0;
                    }
                }
            }
        } else {
            match try_create_mutex() {
                Ok(h) => h,
                Err(ERROR_ALREADY_EXISTS | ERROR_ACCESS_DENIED) => {
                    let ep = endpoint_path();
                    if notify_existing(&ep, command) {
                        return AcquireOutcome::NotifiedExisting;
                    }
                    logger::log_line("WARN", "检测到已有实例但唤醒通信未响应，退出重复实例");
                    return AcquireOutcome::NotifiedExisting;
                }
                Err(code) => {
                    logger::log_line(
                        "WARN",
                        &format!("创建单实例互斥量失败 (code={code})，跳过单实例限制"),
                    );
                    0
                }
            }
        };

        let sink = Arc::new(Mutex::new(WakeSink::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let ep_path = endpoint_path();

        let (port, inner) = match TcpListener::bind("127.0.0.1:0") {
            Ok(listener) => {
                let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
                let token = generate_token();
                if let Some(parent) = ep_path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let _ = std::fs::write(&ep_path, format_endpoint_file(port, &token));
                spawn_tcp_listener(listener, token, Arc::clone(&sink), Arc::clone(&stop));
                (
                    port,
                    Some(GuardInner {
                        mutex,
                        endpoint_path: ep_path,
                        port,
                    }),
                )
            }
            Err(e) => {
                logger::log_line("WARN", &format!("单实例唤醒端口绑定失败: {e}"));
                (
                    0,
                    Some(GuardInner {
                        mutex,
                        endpoint_path: ep_path,
                        port: 0,
                    }),
                )
            }
        };
        let _ = port;

        AcquireOutcome::Primary(InstanceGuard { sink, stop, inner })
    }

    pub(super) fn spawn_tcp_listener(
        listener: TcpListener,
        token: String,
        sink: Arc<Mutex<WakeSink>>,
        stop: Arc<AtomicBool>,
    ) {
        std::thread::spawn(move || {
            for incoming in listener.incoming() {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let Ok(mut stream) = incoming else {
                    continue;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
                let _ = stream.set_write_timeout(Some(Duration::from_millis(300)));
                let mut line = String::new();
                let read_ok = {
                    let mut reader = BufReader::new(&stream);
                    reader.read_line(&mut line).is_ok()
                };
                if !read_ok {
                    continue;
                }
                if let Some(cmd) = parse_authenticated_line(&line, &token) {
                    let _ = writeln!(stream, "OK");
                    if let Ok(mut guard) = sink.lock() {
                        guard.dispatch(cmd);
                    }
                }
            }
        });
    }
}

#[cfg(unix)]
mod unix_impl {
    use super::*;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};

    pub(super) struct GuardInner {
        socket_path: PathBuf,
    }

    impl GuardInner {
        pub(super) fn release(self) {
            let _ = UnixStream::connect(&self.socket_path);
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }

    pub(super) fn try_notify(path: &Path, command: WakeCommand) -> bool {
        let Ok(mut stream) = UnixStream::connect(path) else {
            return false;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(300)));
        if writeln!(stream, "{}", command.as_wire()).is_err() {
            return false;
        }
        let mut resp = String::new();
        let mut reader = BufReader::new(stream);
        reader.read_line(&mut resp).is_ok() && resp.trim() == "OK"
    }

    fn socket_path() -> PathBuf {
        let dir = storage::config_dir();
        let _ = std::fs::create_dir_all(&dir);
        let uid = std::fs::metadata(&dir).map(|m| m.uid()).unwrap_or(0);
        choose_unix_socket_path(&dir, &std::env::temp_dir(), uid)
    }

    pub(super) fn bind_fresh_listener(path: &Path) -> std::io::Result<UnixListener> {
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && meta.file_type().is_socket()
        {
            let _ = std::fs::remove_file(path);
        }
        let listener = UnixListener::bind(path)?;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        Ok(listener)
    }

    pub(super) fn acquire(command: WakeCommand) -> AcquireOutcome {
        let path = socket_path();
        if try_notify(&path, command) {
            return AcquireOutcome::NotifiedExisting;
        }

        let listener = match bind_fresh_listener(&path) {
            Ok(listener) => listener,
            Err(_) => {
                // Concurrent launch race: try notifying the winner once.
                if try_notify(&path, command) {
                    return AcquireOutcome::NotifiedExisting;
                }
                logger::log_line("WARN", "单实例套接字绑定失败，继续启动");
                return AcquireOutcome::Primary(InstanceGuard {
                    sink: Arc::new(Mutex::new(WakeSink::default())),
                    stop: Arc::new(AtomicBool::new(false)),
                    inner: None,
                });
            }
        };

        let sink = Arc::new(Mutex::new(WakeSink::default()));
        let stop = Arc::new(AtomicBool::new(false));
        spawn_unix_listener(listener, Arc::clone(&sink), Arc::clone(&stop));

        AcquireOutcome::Primary(InstanceGuard {
            sink,
            stop,
            inner: Some(GuardInner { socket_path: path }),
        })
    }

    pub(super) fn spawn_unix_listener(
        listener: UnixListener,
        sink: Arc<Mutex<WakeSink>>,
        stop: Arc<AtomicBool>,
    ) {
        std::thread::spawn(move || {
            for incoming in listener.incoming() {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let Ok(mut stream) = incoming else {
                    continue;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
                let _ = stream.set_write_timeout(Some(Duration::from_millis(300)));
                let mut line = String::new();
                let read_ok = {
                    let mut reader = BufReader::new(&stream);
                    reader.read_line(&mut line).is_ok()
                };
                if !read_ok {
                    continue;
                }
                if let Some(cmd) = WakeCommand::parse(&line) {
                    let _ = writeln!(stream, "OK");
                    if let Ok(mut guard) = sink.lock() {
                        guard.dispatch(cmd);
                    }
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_file_roundtrip_and_rejects_malformed() {
        let token = generate_token();
        assert_eq!(token.len(), 32);
        let text = format_endpoint_file(54321, &token);
        assert_eq!(parse_endpoint_file(&text), Some((54321, token.clone())));
        assert_eq!(parse_endpoint_file("0:0123456789abcdef"), None);
        assert_eq!(parse_endpoint_file("1234:short"), None);
        assert_eq!(parse_endpoint_file("1234:zzzzzzzzzzzzzzzz"), None);
        assert_eq!(parse_endpoint_file("not-a-port"), None);
    }

    #[test]
    fn authenticated_line_validates_token_and_command() {
        let token = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            parse_authenticated_line(&format!("{token} WAKE\n"), token),
            Some(WakeCommand::Show)
        );
        assert_eq!(
            parse_authenticated_line(&format!("{token} WAKE_CONNECT\r\n"), token),
            Some(WakeCommand::ShowAndConnect)
        );
        assert_eq!(parse_authenticated_line("wrongtoken WAKE\n", token), None);
        assert_eq!(
            parse_authenticated_line(&format!("{token} WAKE extra\n"), token),
            None
        );
    }

    #[test]
    fn unix_socket_path_falls_back_when_config_dir_is_too_long() {
        let short = choose_unix_socket_path(
            Path::new("/Users/alice/Library/Application Support/GameAccel"),
            Path::new("/tmp"),
            501,
        );
        assert_eq!(
            short,
            PathBuf::from("/Users/alice/Library/Application Support/GameAccel/instance.sock")
        );
        let long_dir = format!(
            "/Users/{}/Library/Application Support/GameAccel",
            "a".repeat(80)
        );
        let fallback = choose_unix_socket_path(Path::new(&long_dir), Path::new("/tmp"), 501);
        assert_eq!(fallback, PathBuf::from("/tmp/game-accel-501.sock"));
    }

    #[test]
    fn wake_sink_buffers_early_wake_and_upgrades_to_connect() {
        let mut sink = WakeSink::default();
        sink.dispatch(WakeCommand::Show);
        sink.dispatch(WakeCommand::ShowAndConnect);
        sink.dispatch(WakeCommand::Show);

        let received = Arc::new(Mutex::new(Vec::new()));
        let recv_cb = Arc::clone(&received);
        sink.attach(Box::new(move |cmd| {
            recv_cb.lock().unwrap().push(cmd);
        }));
        sink.dispatch(WakeCommand::Show);

        assert_eq!(
            *received.lock().unwrap(),
            vec![WakeCommand::ShowAndConnect, WakeCommand::Show]
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_tcp_wake_roundtrip_authenticates_and_dispatches() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let token = generate_token();
        let sink = Arc::new(Mutex::new(WakeSink::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let received = Arc::new(Mutex::new(Vec::new()));
        {
            let recv_cb = Arc::clone(&received);
            sink.lock().unwrap().attach(Box::new(move |cmd| {
                recv_cb.lock().unwrap().push(cmd);
            }));
        }
        windows_impl::spawn_tcp_listener(
            listener,
            token.clone(),
            Arc::clone(&sink),
            Arc::clone(&stop),
        );

        assert!(!windows_impl::send_wake(
            port,
            "badtoken00000000",
            WakeCommand::Show
        ));
        assert!(windows_impl::send_wake(port, &token, WakeCommand::Show));
        assert!(windows_impl::send_wake(
            port,
            &token,
            WakeCommand::ShowAndConnect
        ));

        stop.store(true, Ordering::Release);
        let _ = std::net::TcpStream::connect(("127.0.0.1", port));
        assert_eq!(
            *received.lock().unwrap(),
            vec![WakeCommand::Show, WakeCommand::ShowAndConnect]
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_replaces_stale_file_and_dispatches_wake() {
        let dir = std::env::temp_dir().join(format!("game-accel-si-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("instance.sock");

        // Create a stale socket file left behind by a crashed process.
        let stale = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        drop(stale);
        assert!(sock.exists());

        let listener = unix_impl::bind_fresh_listener(&sock).unwrap();
        let sink = Arc::new(Mutex::new(WakeSink::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let received = Arc::new(Mutex::new(Vec::new()));
        {
            let recv_cb = Arc::clone(&received);
            sink.lock().unwrap().attach(Box::new(move |cmd| {
                recv_cb.lock().unwrap().push(cmd);
            }));
        }
        unix_impl::spawn_unix_listener(listener, Arc::clone(&sink), Arc::clone(&stop));

        assert!(unix_impl::try_notify(&sock, WakeCommand::Show));
        assert!(unix_impl::try_notify(&sock, WakeCommand::ShowAndConnect));

        stop.store(true, Ordering::Release);
        let _ = std::os::unix::net::UnixStream::connect(&sock);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            *received.lock().unwrap(),
            vec![WakeCommand::Show, WakeCommand::ShowAndConnect]
        );
    }
}
