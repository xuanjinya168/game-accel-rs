mod ipc;
mod resident;
mod route;
mod settings;

pub use self::resident::ResidentServiceStatus;
pub(crate) use self::route::TUN_BROADCAST;

use self::ipc::{
    Network, Reply, Request, SocketDirectory, check_peer, peer_uid, read_frame, receive_device,
    send_device, send_frame,
};
use self::resident::shell_quote;
use self::route::{TUN_PREFIXES, Tun, owns_tun_prefix, physical_interfaces, restore_pinned_routes};
use anyhow::{Context, Result, anyhow, bail, ensure};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener as StdUnixListener, UnixStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::UnixListener;
use tokio::sync::watch;

#[derive(Debug, Clone, Copy)]
pub enum Mode {
    Tun,
    SystemProxy { guard: bool },
}

pub(crate) struct TunDevice {
    pub device: OwnedFd,
    pub name: String,
    pub ipv4: u32,
    pub ipv6: Option<u32>,
}

pub(crate) struct Lease {
    socket: tokio::net::UnixStream,
    pub tun: Option<TunDevice>,
}

const AUTH_SCRIPT: &str = "on run argv
    do shell script (item 1 of argv) with administrator privileges
end run";

pub(crate) fn validate_system_proxy_bind_ip(ip: IpAddr) -> Result<()> {
    ensure!(
        ip.is_loopback() || ip.is_unspecified(),
        "系统代理需要本地回环或通配监听地址（如 127.0.0.1:1080 或 0.0.0.0:1080）"
    );
    Ok(())
}

pub(crate) fn normalize_system_proxy_listen(listen: SocketAddr) -> Result<SocketAddr> {
    ensure!(listen.port() != 0, "系统代理需要有效的本地监听端口");
    validate_system_proxy_bind_ip(listen.ip())?;
    let ip = match listen.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        other => other,
    };
    Ok(SocketAddr::new(ip, listen.port()))
}

async fn spawn_oneshot_helper(
    shutdown: &mut watch::Receiver<bool>,
) -> Result<Option<tokio::net::UnixStream>> {
    let directory = SocketDirectory::create()?;
    let path = directory.0.join("control");
    let listener = UnixListener::bind(&path)?;
    let executable = std::env::current_exe()?;
    let digest = file_sha256_hex(&executable)?;
    // Verify the copied executable in a root-owned directory before running it.
    let script = format!(
        "set -eu; umask 077; work=$(/usr/bin/mktemp -d /private/var/run/gameaccel-auth.XXXXXX); \
         trap '/bin/rm -f \"$work/helper\"; /bin/rmdir \"$work\"' EXIT; \
         /bin/cp {} \"$work/helper\"; \
         actual=$(/usr/bin/shasum -a 256 \"$work/helper\"); \
         test \"${{actual%% *}}\" = {}; \
         (trap '/bin/rm -f \"$work/helper\"; /bin/rmdir \"$work\"' EXIT; \
          /usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin \"$work/helper\" --macos-network-helper {} {} {}) \
         </dev/null >/dev/null 2>&1 & trap - EXIT",
        shell_quote(executable.to_str().context("应用路径不是 UTF-8")?),
        shell_quote(&digest),
        shell_quote(path.to_str().context("授权套接字路径无效")?),
        unsafe { libc::geteuid() },
        std::process::id(),
    );
    let mut command = tokio::process::Command::new("/usr/bin/osascript");
    command
        .args(["-e", AUTH_SCRIPT, &script])
        .kill_on_drop(true);
    let mut authorization = tokio::spawn(async move { command.output().await });
    let stream = tokio::select! {
        biased;
        _ = shutdown.changed() => {
            authorization.abort();
            return Ok(None);
        }
        result = &mut authorization => {
            let output = result??;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                if stderr.contains("-128") {
                    bail!("已取消 macOS 管理员授权");
                }
                bail!("无法启动 macOS 网络助手：{}", stderr.trim());
            }
            tokio::select! {
                _ = shutdown.changed() => return Ok(None),
                stream = tokio::time::timeout(Duration::from_secs(8), listener.accept()) => {
                    stream.context("macOS 网络助手授权后未连接")??.0
                }
            }
        }
        stream = listener.accept() => stream?.0,
    };
    check_peer(&stream, 0, None)?;
    Ok(Some(stream))
}

enum ResidentConnect {
    Connected(tokio::net::UnixStream),
    Fallback,
    Cancelled,
}

enum ResidentWait {
    Ready,
    TimedOut,
    Cancelled,
}

async fn connect_resident_helper(shutdown: &mut watch::Receiver<bool>) -> ResidentConnect {
    let connect = tokio::time::timeout(
        resident::CONNECT_TIMEOUT,
        tokio::net::UnixStream::connect(resident::SOCKET_PATH),
    );
    let stream = tokio::select! {
        biased;
        _ = shutdown.changed() => return ResidentConnect::Cancelled,
        result = connect => match result {
            Ok(Ok(stream)) => stream,
            Ok(Err(_)) | Err(_) => return ResidentConnect::Fallback,
        },
    };
    if check_peer(&stream, 0, None).is_err() {
        return ResidentConnect::Fallback;
    }
    ResidentConnect::Connected(stream)
}

async fn run_elevated_script_cancellable(
    script: String,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<bool> {
    let mut command = tokio::process::Command::new("/usr/bin/osascript");
    command
        .args(["-e", AUTH_SCRIPT, &script])
        .stdin(Stdio::null())
        .kill_on_drop(true);
    let mut authorization = tokio::spawn(async move { command.output().await });
    let output = tokio::select! {
        biased;
        _ = shutdown.changed() => {
            authorization.abort();
            return Ok(false);
        }
        result = &mut authorization => result??,
    };
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("-128") {
            bail!("已取消 macOS 管理员授权");
        }
        bail!("无法安装 macOS 常驻网络服务：{}", stderr.trim());
    }
    Ok(true)
}

async fn wait_for_resident_socket(
    shutdown: &mut watch::Receiver<bool>,
    budget: Duration,
) -> ResidentWait {
    let deadline = tokio::time::Instant::now() + budget;
    loop {
        if *shutdown.borrow() {
            return ResidentWait::Cancelled;
        }
        let (marker_exists, socket_alive) = resident::probe_resident().await;
        if marker_exists && socket_alive {
            return ResidentWait::Ready;
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return ResidentWait::TimedOut;
        }
        let step = Duration::from_millis(100).min(deadline - now);
        tokio::select! {
            biased;
            _ = shutdown.changed() => return ResidentWait::Cancelled,
            _ = tokio::time::sleep(step) => {}
        }
    }
}

pub(crate) async fn acquire(
    mode: Mode,
    listen: SocketAddr,
    servers: Vec<IpAddr>,
    mtu: u16,
    mut shutdown: watch::Receiver<bool>,
) -> Result<Option<Lease>> {
    if *shutdown.borrow() {
        return Ok(None);
    }
    let request = match mode {
        Mode::SystemProxy { guard } => Request::SystemProxy {
            listen: normalize_system_proxy_listen(listen)?,
            guard,
        },
        Mode::Tun => {
            tokio::task::spawn_blocking(physical_interfaces).await??;
            Request::Tun { servers, mtu }
        }
    };
    let (exe_str, current_digest, installed_digest) =
        tokio::task::spawn_blocking(read_executable_digests).await??;
    let (marker_exists, socket_alive) = resident::probe_resident().await;
    if *shutdown.borrow() {
        return Ok(None);
    }
    let stream = match resident::decide_resident_action(
        marker_exists,
        socket_alive,
        installed_digest.as_deref(),
        &current_digest,
    ) {
        resident::ResidentAction::ConnectResident => {
            match connect_resident_helper(&mut shutdown).await {
                ResidentConnect::Connected(stream) => stream,
                ResidentConnect::Cancelled => return Ok(None),
                ResidentConnect::Fallback => {
                    let Some(stream) = spawn_oneshot_helper(&mut shutdown).await? else {
                        return Ok(None);
                    };
                    stream
                }
            }
        }
        resident::ResidentAction::SpawnOneshot => {
            let Some(stream) = spawn_oneshot_helper(&mut shutdown).await? else {
                return Ok(None);
            };
            stream
        }
        resident::ResidentAction::InstallAndConnect => {
            let script = resident::build_install_script(&exe_str, &current_digest)?;
            if !run_elevated_script_cancellable(script, &mut shutdown).await? {
                return Ok(None);
            }
            match wait_for_resident_socket(&mut shutdown, Duration::from_secs(5)).await {
                ResidentWait::Ready => match connect_resident_helper(&mut shutdown).await {
                    ResidentConnect::Connected(stream) => stream,
                    ResidentConnect::Cancelled => return Ok(None),
                    ResidentConnect::Fallback => {
                        let Some(stream) = spawn_oneshot_helper(&mut shutdown).await? else {
                            return Ok(None);
                        };
                        stream
                    }
                },
                ResidentWait::Cancelled => return Ok(None),
                ResidentWait::TimedOut => {
                    let Some(stream) = spawn_oneshot_helper(&mut shutdown).await? else {
                        return Ok(None);
                    };
                    stream
                }
            }
        }
    };
    let handshake = tokio::task::spawn_blocking(move || -> Result<_> {
        let mut socket = stream.into_std()?;
        socket.set_nonblocking(false)?;
        socket.set_read_timeout(Some(Duration::from_secs(15)))?;
        socket.set_write_timeout(Some(Duration::from_secs(5)))?;
        send_frame(&mut socket, &request)?;
        let tun = match read_frame(&mut socket)? {
            Reply::Restored => bail!("网络助手提前结束了接管"),
            Reply::Proxy => None,
            Reply::Tun(network) => Some(TunDevice {
                device: receive_device(&socket)?,
                name: network.name,
                ipv4: network.ipv4,
                ipv6: network.ipv6,
            }),
            Reply::Error(error) => bail!("{error}"),
        };
        ensure!(
            tun.is_some() == matches!(request, Request::Tun { .. }),
            "网络助手模式不匹配"
        );
        socket.set_nonblocking(true)?;
        Ok((socket, tun))
    });
    // After handing the helper a request, hold the caller's session lock through
    // cleanup even if the user cancels while the helper is installing routes.
    let (socket, tun) = handshake.await??;
    let lease = Lease {
        socket: tokio::net::UnixStream::from_std(socket)?,
        tun,
    };
    if *shutdown.borrow() {
        lease.finish().await?;
        return Ok(None);
    }
    Ok(Some(lease))
}

impl Lease {
    pub(crate) async fn unexpected_exit(&self) -> anyhow::Error {
        let _ = self
            .socket
            .async_io(tokio::io::Interest::READABLE, || {
                let mut byte = 0u8;
                let result = unsafe {
                    libc::recv(
                        self.socket.as_raw_fd(),
                        (&mut byte as *mut u8).cast(),
                        1,
                        libc::MSG_PEEK,
                    )
                };
                if result < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(result)
                }
            })
            .await;
        anyhow!("macOS 网络助手已退出或网络服务已变更")
    }

    pub(crate) async fn finish(mut self) -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        self.tun.take();
        let shutdown = self.socket.shutdown().await;
        let len = self
            .socket
            .read_u32()
            .await
            .context("未收到 macOS 网络恢复确认")? as usize;
        ensure!(len <= 16_384, "网络助手消息过大");
        let mut body = vec![0; len];
        self.socket.read_exact(&mut body).await?;
        match serde_json::from_slice(&body)? {
            Reply::Restored => (),
            Reply::Error(error) => bail!("macOS 网络恢复未完成：{error}"),
            _ => bail!("网络助手返回了无效的恢复状态"),
        }
        if let Err(error) = shutdown
            && !matches!(
                error.kind(),
                io::ErrorKind::NotConnected | io::ErrorKind::BrokenPipe
            )
        {
            return Err(error.into());
        }
        Ok(())
    }
}

/// Dispatched before the GUI initializes, only in the authorized network process.
pub fn run_helper(path: &Path, uid: u32, pid: i32) -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == 0 && uid != 0 && pid > 1,
        "无效的网络助手身份"
    );
    let mut socket = UnixStream::connect(path)?;
    check_peer(&socket, uid, Some(pid))?;
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    let request: Request = read_frame(&mut socket)?;
    // `run_privileged` drops its recovery lock before returning so a queued session can
    // acquire it immediately once the client observes `Reply::Restored`.
    match run_privileged(&mut socket, request) {
        Ok(()) => send_frame(&mut socket, &Reply::Restored),
        Err(error) => {
            let _ = send_frame(&mut socket, &Reply::Error(format!("{error:#}")));
            Err(error)
        }
    }
}

fn console_owner_uid() -> Result<u32> {
    let meta = fs::symlink_metadata("/dev/console").context("无法读取 /dev/console 所有者")?;
    let uid = meta.uid();
    ensure!(uid != 0, "当前没有已登录的桌面控制台用户");
    Ok(uid)
}

fn is_console_user_peer(socket: &UnixStream) -> bool {
    let Ok(console_uid) = console_owner_uid() else {
        return false;
    };
    peer_uid(socket).is_ok_and(|uid| uid != 0 && uid == console_uid)
}

fn bind_resident_listener(socket_path: &Path, require_root_owner: bool) -> Result<StdUnixListener> {
    let dir = socket_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .context("无效的常驻套接字路径")?;
    match fs::DirBuilder::new().mode(0o755).create(dir) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    let dir_meta = fs::symlink_metadata(dir)?;
    ensure!(
        dir_meta.file_type().is_dir(),
        "常驻套接字父目录必须是普通目录，不能是符号链接"
    );
    if require_root_owner {
        ensure!(dir_meta.uid() == 0, "常驻套接字父目录必须归 root 所有");
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?;
    match fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            ensure!(
                meta.file_type().is_socket(),
                "常驻套接字路径被非套接字文件占用"
            );
            fs::remove_file(socket_path)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let listener = StdUnixListener::bind(socket_path)?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o666))?;
    Ok(listener)
}

struct BusyGuard(Arc<AtomicBool>);

impl Drop for BusyGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

struct PendingGuard(Arc<AtomicUsize>);

impl Drop for PendingGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn serve_resident<F, H>(
    listener: StdUnixListener,
    stop: Arc<AtomicBool>,
    allow_peer: F,
    handle_request: H,
) where
    F: Fn(&UnixStream) -> bool,
    H: Fn(&mut UnixStream, Request) -> Result<()> + Send + Sync + 'static,
{
    const MAX_PENDING_CONNS: usize = 8;
    let busy = Arc::new(AtomicBool::new(false));
    let pending = Arc::new(AtomicUsize::new(0));
    let handle_request = Arc::new(handle_request);

    for incoming in listener.incoming() {
        if stop.load(Ordering::Acquire) {
            break;
        }
        let mut socket = match incoming {
            Ok(socket) => socket,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        if !allow_peer(&socket) {
            continue;
        }
        if pending.fetch_add(1, Ordering::AcqRel) >= MAX_PENDING_CONNS {
            pending.fetch_sub(1, Ordering::AcqRel);
            continue;
        }
        let pending_guard = PendingGuard(Arc::clone(&pending));
        let busy_slot = Arc::clone(&busy);
        let handler = Arc::clone(&handle_request);
        std::thread::spawn(move || {
            let _pending = pending_guard;
            let _ = socket.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = socket.set_write_timeout(Some(Duration::from_secs(5)));
            let Ok(request) = read_frame::<Request>(&mut socket) else {
                // Probes connect and disconnect immediately without sending a request.
                return;
            };
            if busy_slot
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                let _ = send_frame(
                    &mut socket,
                    &Reply::Error("另一 GameAccel 会话正在使用 macOS 网络设置".into()),
                );
                return;
            }
            let busy_guard = BusyGuard(busy_slot);
            drop(_pending);
            let result = handler(&mut socket, request);
            // Release the exclusive busy slot before acknowledging completion so an immediate
            // follow-up session (mode/node switch, reconnect) never races with our teardown.
            drop(busy_guard);
            match result {
                Ok(()) => {
                    let _ = send_frame(&mut socket, &Reply::Restored);
                }
                Err(error) => {
                    let _ = send_frame(&mut socket, &Reply::Error(format!("{error:#}")));
                }
            }
        });
    }
}

/// Dispatched before the GUI initializes to restore any leftover macOS proxy/route state.
pub fn run_restore() -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "恢复 macOS 网络设置必须以 root 权限运行"
    );
    let state = settings::State::lock()?;
    state.restore_proxy()?;
    restore_pinned_routes(&state.route_journal())?;
    Ok(())
}

fn file_sha256_hex(path: &Path) -> Result<String> {
    let binary = fs::read(path)?;
    let digest = ring::digest::digest(&ring::digest::SHA256, &binary);
    Ok(digest
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>())
}

fn run_elevated_script(script: &str) -> Result<()> {
    let output = Command::new("/usr/bin/osascript")
        .args(["-e", AUTH_SCRIPT, script])
        .stdin(Stdio::null())
        .output()
        .context("无法调用 osascript 请求管理员授权")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("-128") {
            bail!("已取消 macOS 管理员授权");
        }
        bail!("macOS 管理员授权执行失败：{}", stderr.trim());
    }
    Ok(())
}

fn read_executable_digests() -> Result<(String, String, Option<String>)> {
    let executable = std::env::current_exe()?;
    let exe_str = executable
        .to_str()
        .context("应用路径不是 UTF-8")?
        .to_owned();
    let current_digest = file_sha256_hex(&executable)?;
    let installed_path = Path::new(resident::HELPER_BIN_PATH);
    let installed_digest =
        if fs::symlink_metadata(installed_path).is_ok_and(|meta| meta.file_type().is_file()) {
            file_sha256_hex(installed_path).ok()
        } else {
            None
        };
    Ok((exe_str, current_digest, installed_digest))
}

/// Probe the resident LaunchDaemon status, including whether the installed helper binary matches
/// the currently running executable's SHA-256 digest.
pub async fn resident_service_status() -> ResidentServiceStatus {
    let (marker_exists, socket_alive) = resident::probe_resident().await;
    if !marker_exists {
        return ResidentServiceStatus::NotInstalled;
    }
    let digests = tokio::task::spawn_blocking(read_executable_digests).await;
    let (current_digest, installed_digest) = match digests {
        Ok(Ok((_, current, installed))) => (current, installed),
        _ => (String::new(), None),
    };
    resident::classify_resident_status(
        marker_exists,
        socket_alive,
        installed_digest.as_deref(),
        &current_digest,
    )
}

/// Install or upgrade the resident macOS LaunchDaemon via one `osascript` elevation.
pub fn install_resident_service() -> Result<()> {
    let executable = std::env::current_exe()?;
    let digest = file_sha256_hex(&executable)?;
    let exe_str = executable.to_str().context("应用路径不是 UTF-8")?;
    let script = resident::build_install_script(exe_str, &digest)?;
    run_elevated_script(&script)
}

/// Uninstall the resident macOS LaunchDaemon via one `osascript` elevation.
pub fn uninstall_resident_service() -> Result<()> {
    let script = resident::build_uninstall_script();
    run_elevated_script(&script)
}

/// Dispatched before the GUI initializes, only in the resident LaunchDaemon process.
pub fn run_resident(socket_path: &Path) -> Result<()> {
    run_restore()?;
    let listener = bind_resident_listener(socket_path, true)?;
    let stop = Arc::new(AtomicBool::new(false));
    serve_resident(listener, stop, is_console_user_peer, run_privileged);
    Ok(())
}

fn run_privileged(socket: &mut UnixStream, request: Request) -> Result<()> {
    let state = settings::State::lock()?;
    state.restore_proxy()?;
    restore_pinned_routes(&state.route_journal())?;
    let service = settings::primary_service()?;
    match request {
        Request::Tun { servers, mtu } => {
            let tun = Tun::start(&servers, mtu, state.route_journal())?;
            let name = tun.device.name()?;
            send_frame(
                socket,
                &Reply::Tun(Network {
                    name: name.clone(),
                    ipv4: tun.ipv4,
                    ipv6: tun.ipv6,
                }),
            )?;
            send_device(socket, &tun.device)?;
            wait_for_stop(socket, &service, Some(&name), None);
            tun.finish()?;
        }
        Request::SystemProxy { listen, guard } => {
            ensure!(
                listen.ip().is_loopback() && listen.port() != 0,
                "无效的系统代理地址"
            );
            let applied = state.enable_proxy(&service, listen)?;
            let proxy_guard = guard.then_some((&state, &applied));
            let run = send_frame(socket, &Reply::Proxy)
                .map(|()| wait_for_stop(socket, &service, None, proxy_guard));
            let restored = state.restore_proxy();
            run.and(restored)?;
        }
    }
    Ok(())
}

fn wait_for_stop(
    socket: &mut UnixStream,
    service: &str,
    tun: Option<&str>,
    proxy_guard: Option<(&settings::State, &settings::Dictionary)>,
) {
    let _ = socket.set_read_timeout(Some(Duration::from_secs(2)));
    let mut byte = [0];
    let mut guard_ticks: u8 = 0;
    loop {
        match socket.read(&mut byte) {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                if settings::primary_service().as_deref().ok() != Some(service) {
                    break;
                }
                if let Some(name) = tun
                    && !TUN_PREFIXES.iter().all(|(family, prefix, _)| {
                        owns_tun_prefix(family, prefix, name).unwrap_or(false)
                    })
                {
                    break;
                }
                if let Some((state, applied)) = proxy_guard {
                    guard_ticks = guard_ticks.wrapping_add(1);
                    // Check every ~10s (5 x 2s timeout ticks) and re-apply synchronously on the
                    // same thread that later runs `restore_proxy`, eliminating any restore race.
                    if guard_ticks.is_multiple_of(5) {
                        let _ = state.ensure_proxy_applied(service, applied);
                    }
                }
            }
            _ => break,
        }
    }
}

fn private_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_cleanup_failure_reaches_the_client() {
        use tokio::io::AsyncWriteExt;
        let (socket, mut helper) = tokio::net::UnixStream::pair().unwrap();
        let reply = serde_json::to_vec(&Reply::Error("route delete failed".into())).unwrap();
        helper.write_u32(reply.len() as u32).await.unwrap();
        helper.write_all(&reply).await.unwrap();
        let error = Lease { socket, tun: None }.finish().await.unwrap_err();
        assert!(error.to_string().contains("route delete failed"));
    }

    #[test]
    fn resident_listener_replaces_stale_socket_and_survives_immediate_disconnect() {
        let dir = SocketDirectory::create().unwrap();
        let sub = dir.0.join("resident");
        let sock_path = sub.join("control");

        fs::create_dir(&sub).unwrap();
        let stale = StdUnixListener::bind(&sock_path).unwrap();
        drop(stale);
        assert!(sock_path.exists());

        let listener = bind_resident_listener(&sock_path, false).unwrap();
        let dir_mode = fs::symlink_metadata(&sub).unwrap().mode() & 0o777;
        let sock_mode = fs::symlink_metadata(&sock_path).unwrap().mode() & 0o777;
        assert_eq!(dir_mode, 0o755);
        assert_eq!(sock_mode, 0o666);

        let link_dir = dir.0.join("link-dir");
        std::os::unix::fs::symlink(&sub, &link_dir).unwrap();
        assert!(bind_resident_listener(&link_dir.join("control"), false).is_err());

        let stop = Arc::new(AtomicBool::new(false));
        let stop_loop = Arc::clone(&stop);
        let server = std::thread::spawn(move || {
            serve_resident(listener, stop_loop, |_| true, |_socket, _req| Ok(()));
        });

        let probe = UnixStream::connect(&sock_path).unwrap();
        drop(probe);

        // Two back-to-back sessions verify both probe resilience and that `busy` is released
        // before `Reply::Restored` reaches the client.
        for _ in 0..2 {
            let mut client = UnixStream::connect(&sock_path).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            send_frame(
                &mut client,
                &Request::SystemProxy {
                    listen: "127.0.0.1:1080".parse().unwrap(),
                    guard: false,
                },
            )
            .unwrap();
            assert!(matches!(
                read_frame::<Reply>(&mut client).unwrap(),
                Reply::Restored
            ));
            drop(client);
        }

        stop.store(true, Ordering::Release);
        let _ = UnixStream::connect(&sock_path);
        server.join().unwrap();

        let _ = fs::remove_file(&link_dir);
        let _ = fs::remove_file(&sock_path);
        let _ = fs::remove_dir(&sub);
    }

    #[test]
    fn normalizes_wildcard_system_proxy_listen_addrs() {
        assert_eq!(
            normalize_system_proxy_listen("127.0.0.1:1080".parse().unwrap()).unwrap(),
            "127.0.0.1:1080".parse().unwrap()
        );
        assert_eq!(
            normalize_system_proxy_listen("0.0.0.0:1080".parse().unwrap()).unwrap(),
            "127.0.0.1:1080".parse().unwrap()
        );
        assert_eq!(
            normalize_system_proxy_listen("[::]:1080".parse().unwrap()).unwrap(),
            "[::1]:1080".parse().unwrap()
        );
        assert!(normalize_system_proxy_listen("192.168.1.5:1080".parse().unwrap()).is_err());
        assert!(normalize_system_proxy_listen("127.0.0.1:0".parse().unwrap()).is_err());
    }

    #[tokio::test]
    async fn ending_a_lease_waits_for_restoration() {
        let (socket, mut helper) = tokio::net::UnixStream::pair().unwrap();
        let lease = Lease { socket, tun: None };
        let finish = tokio::spawn(lease.finish());
        let mut bytes = Vec::new();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        helper.read_to_end(&mut bytes).await.unwrap();
        assert!(!finish.is_finished());
        let reply = serde_json::to_vec(&Reply::Restored).unwrap();
        helper.write_u32(reply.len() as u32).await.unwrap();
        helper.write_all(&reply).await.unwrap();
        finish.await.unwrap().unwrap();
    }
}
