mod resident;
mod settings;

pub use self::resident::ResidentServiceStatus;

use anyhow::{Context, Result, anyhow, bail, ensure};
use nix::sys::socket::{ControlMessage, ControlMessageOwned, MsgFlags, recvmsg, sendmsg};
use serde::{Deserialize, Serialize};
use std::ffi::{CStr, CString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, IoSlice, IoSliceMut, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener as StdUnixListener, UnixStream};
use std::path::{Path, PathBuf};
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

#[derive(Serialize, Deserialize)]
enum Request {
    Tun {
        servers: Vec<IpAddr>,
        mtu: u16,
    },
    SystemProxy {
        listen: SocketAddr,
        #[serde(default)]
        guard: bool,
    },
}

#[derive(Serialize, Deserialize)]
struct Network {
    name: String,
    ipv4: u32,
    ipv6: Option<u32>,
}

#[derive(Serialize, Deserialize)]
enum Reply {
    Restored,
    Proxy,
    Tun(Network),
    Error(String),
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

use self::resident::shell_quote;

const AUTH_SCRIPT: &str = "on run argv
    do shell script (item 1 of argv) with administrator privileges
end run";

struct SocketDirectory(PathBuf);

impl SocketDirectory {
    fn create() -> io::Result<Self> {
        let mut template = *b"/tmp/gameaccel.XXXXXX\0";
        let path = unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) };
        if path.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(PathBuf::from(std::ffi::OsStr::from_bytes(
            unsafe { CStr::from_ptr(path) }.to_bytes(),
        ))))
    }
}

use std::os::unix::ffi::OsStrExt;

impl Drop for SocketDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("control"));
        let _ = fs::remove_dir(&self.0);
    }
}

fn peer_uid(socket: &impl AsRawFd) -> io::Result<u32> {
    let (mut uid, mut gid) = (0, 0);
    if unsafe { libc::getpeereid(socket.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(uid)
}

fn check_peer(socket: &impl AsRawFd, expected_uid: u32, expected_pid: Option<i32>) -> Result<()> {
    let uid = peer_uid(socket)?;
    let fd = socket.as_raw_fd();
    ensure!(uid == expected_uid, "本地网络助手连接身份不匹配");
    if let Some(expected_pid) = expected_pid {
        let mut pid: libc::pid_t = 0;
        let mut len = size_of::<libc::pid_t>() as libc::socklen_t;
        let ret = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                (&mut pid as *mut libc::pid_t).cast(),
                &mut len,
            )
        };
        ensure!(
            ret == 0 && pid == expected_pid,
            "网络助手发起进程身份不匹配"
        );
    }
    Ok(())
}

const TUN_IPV4: std::net::Ipv4Addr = std::net::Ipv4Addr::new(198, 18, 1, 1);
const TUN_PREFIX: u8 = 30;
pub(crate) const TUN_BROADCAST: std::net::Ipv4Addr =
    std::net::Ipv4Addr::from_bits(TUN_IPV4.to_bits() | (u32::MAX >> TUN_PREFIX));

fn send_frame(socket: &mut UnixStream, body: &impl Serialize) -> Result<()> {
    let bytes = serde_json::to_vec(body)?;
    ensure!(bytes.len() <= 16_384, "网络助手消息过大");
    socket.write_all(&(bytes.len() as u32).to_be_bytes())?;
    socket.write_all(&bytes)?;
    Ok(())
}

fn read_frame<T: for<'de> Deserialize<'de>>(socket: &mut UnixStream) -> Result<T> {
    let mut len = [0; 4];
    socket.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    ensure!(len <= 16_384, "网络助手消息过大");
    let mut bytes = vec![0; len];
    socket.read_exact(&mut bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn send_device(socket: &UnixStream, device: &impl AsRawFd) -> Result<()> {
    let fds = [device.as_raw_fd()];
    let written = sendmsg::<()>(
        socket.as_raw_fd(),
        &[IoSlice::new(b"T")],
        &[ControlMessage::ScmRights(&fds)],
        MsgFlags::empty(),
        None,
    )?;
    ensure!(written == 1, "无法发送 TUN 文件描述符");
    Ok(())
}

fn receive_device(socket: &UnixStream) -> Result<OwnedFd> {
    let mut payload = [0];
    let mut slices = [IoSliceMut::new(&mut payload)];
    let mut ancillary = nix::cmsg_space!([libc::c_int; 1]);
    let message = recvmsg::<()>(
        socket.as_raw_fd(),
        &mut slices,
        Some(&mut ancillary),
        MsgFlags::empty(),
    )?;
    let mut devices = Vec::new();
    for control in message.cmsgs()? {
        if let ControlMessageOwned::ScmRights(fds) = control {
            for fd in fds {
                devices.push(unsafe { OwnedFd::from_raw_fd(fd) });
            }
        }
    }
    ensure!(
        message.bytes == 1 && devices.len() == 1,
        "未收到 TUN 文件描述符"
    );
    let device = devices.pop().unwrap();
    if unsafe { libc::fcntl(device.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(device)
}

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
    let binary = fs::read(&executable)?;
    let digest = ring::digest::digest(&ring::digest::SHA256, &binary);
    let digest = digest
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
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

const ROUTE_COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

fn route(args: &[&str]) -> Result<String> {
    #[cfg(test)]
    {
        if let Some(result) = tests::mock_route(args) {
            return result;
        }
        ensure!(
            args.get(1) == Some(&"get"),
            "unit tests require a mock for route mutations"
        );
    }
    use std::os::unix::process::CommandExt;
    let mut child = Command::new("/sbin/route")
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .context("无法运行 macOS route")?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_task = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_task = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stderr_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });
    let deadline = std::time::Instant::now() + ROUTE_COMMAND_TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            if let Ok(pgid) = libc::pid_t::try_from(child.id()) {
                unsafe {
                    libc::killpg(pgid, libc::SIGKILL);
                }
            } else {
                let _ = child.kill();
            }
            let _ = child.wait();
            let _ = stdout_task.join();
            let _ = stderr_task.join();
            bail!(
                "macOS route {} 执行超时（超过 {} 秒）",
                args.join(" "),
                ROUTE_COMMAND_TIMEOUT.as_secs()
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let stdout = stdout_task.join().unwrap_or_default();
    let stderr = stderr_task.join().unwrap_or_default();
    parse_route_output(
        args,
        std::process::Output {
            status,
            stdout,
            stderr,
        },
    )
}

fn parse_route_output(args: &[&str], result: std::process::Output) -> Result<String> {
    let diagnostic = String::from_utf8_lossy(&result.stderr);
    // Darwin route get may report a routing-socket failure with exit status zero.
    ensure!(
        result.status.success() && diagnostic.trim().is_empty(),
        "macOS route {} ({}): {}",
        args.join(" "),
        result.status,
        diagnostic.trim()
    );
    let output = String::from_utf8(result.stdout)?;
    if args.get(1) == Some(&"get") {
        ensure!(
            get_field(&output, "destination:").is_some() && get_field(&output, "flags:").is_some(),
            "macOS route {} 返回了不完整的路由信息",
            args.join(" ")
        );
    }
    Ok(output)
}

fn get_field<'a>(output: &'a str, field: &str) -> Option<&'a str> {
    output
        .lines()
        .find_map(|line| line.trim().strip_prefix(field))
        .map(str::trim)
}

fn route_get(destination: &str, ipv6: bool) -> Result<String> {
    route(&[
        "-n",
        "get",
        if ipv6 { "-inet6" } else { "-inet" },
        destination,
    ])
}

fn route_interface(destination: &str, ipv6: bool) -> Result<String> {
    let info = route_get(destination, ipv6)?;
    Ok(get_field(&info, "interface:")
        .context("未找到 macOS 出口网卡")?
        .to_owned())
}

fn interface_index(name: &str) -> Result<u32> {
    let name = CString::new(name)?;
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    ensure!(index != 0, "macOS 出口网卡已失效");
    Ok(index)
}

struct PhysicalGateway {
    interface: String,
    index: u32,
    gateway: String,
}

fn physical_gateway(ipv6: bool) -> Result<PhysicalGateway> {
    let info = route_get("default", ipv6)?;
    let interface = get_field(&info, "interface:").context("找不到物理出口")?;
    let gateway = get_field(&info, "gateway:").context("找不到物理网关")?;
    ensure!(!interface.starts_with("utun"), "默认路由已由其他 VPN 接管");
    Ok(PhysicalGateway {
        index: interface_index(interface)?,
        interface: interface.to_owned(),
        gateway: gateway.to_owned(),
    })
}

fn physical_interfaces() -> Result<(PhysicalGateway, Option<PhysicalGateway>)> {
    // A VPN can capture traffic using two /1 prefixes while leaving default intact.
    for (_, _, probe) in TUN_PREFIXES {
        match route_interface(probe, probe.contains(':')) {
            Ok(interface) => ensure!(
                !interface.starts_with("utun"),
                "当前有其他 VPN 正在接管流量，请先断开它再启动 GameAccel TUN"
            ),
            Err(error) if probe.contains(':') && error.to_string().contains("not in table") => (),
            Err(error) => return Err(error),
        }
    }
    let ipv6 = match physical_gateway(true) {
        Ok(gateway) => Some(gateway),
        Err(error) if error.to_string().contains("not in table") => None,
        Err(error) => return Err(error),
    };
    Ok((physical_gateway(false)?, ipv6))
}

const TUN_PREFIXES: [(&str, &str, &str); 4] = [
    ("-inet", "0.0.0.0/1", "1.1.1.1"),
    ("-inet", "128.0.0.0/1", "203.0.113.9"),
    ("-inet6", "::/1", "2001:db8::9"),
    ("-inet6", "8000::/1", "9000::9"),
];

struct Routes {
    interface: String,
    prefixes: Vec<(&'static str, &'static str)>,
}

fn owns_tun_prefix(family: &str, prefix: &str, interface: &str) -> Result<bool> {
    let info = route(&["-n", "get", family, "-net", prefix])?;
    let destination = get_field(&info, "destination:");
    let network = prefix.trim_end_matches("/1");
    let mask = if family == "-inet" {
        "128.0.0.0"
    } else {
        "8000::"
    };
    Ok(
        (destination == Some(network) || (destination == Some("default") && network == "0.0.0.0"))
            && get_field(&info, "mask:") == Some(mask)
            && get_field(&info, "interface:") == Some(interface)
            && get_field(&info, "flags:")
                .is_some_and(|flags| flags.contains("STATIC") && !flags.contains("IFSCOPE")),
    )
}

#[derive(Serialize, Deserialize)]
struct PinnedRoute {
    #[serde(alias = "server")]
    destination: IpAddr,
    gateway: String,
    interface: String,
    #[serde(default)]
    scoped_half: bool,
}

impl PinnedRoute {
    fn command(&self, action: &str) -> Result<String> {
        let family = if self.destination.is_ipv6() {
            "-inet6"
        } else {
            "-inet"
        };
        let target = if self.scoped_half {
            format!("{}/1", self.destination)
        } else {
            self.destination.to_string()
        };
        let mut args = vec!["-n", action, family];
        if self.scoped_half {
            args.extend(["-net", "-ifscope", &self.interface]);
        } else {
            args.push("-host");
        }
        args.push(&target);
        if action != "get" {
            args.push(&self.gateway);
        }
        route(&args)
    }

    fn matches(&self, info: &str) -> bool {
        let flags = get_field(info, "flags:").unwrap_or_default();
        let destination_matches = match get_field(info, "destination:") {
            Some("default") => self.destination.is_unspecified(),
            Some(ip) => ip.parse::<IpAddr>().ok() == Some(self.destination),
            None => false,
        };
        let prefix_matches = if self.scoped_half {
            let mask = if self.destination.is_ipv6() {
                "8000::"
            } else {
                "128.0.0.0"
            };
            flags.contains("IFSCOPE") && get_field(info, "mask:") == Some(mask)
        } else {
            flags.contains("HOST")
        };
        destination_matches
            && prefix_matches
            && flags.contains("STATIC")
            && get_field(info, "gateway:") == Some(&self.gateway)
            && get_field(info, "interface:") == Some(&self.interface)
    }
}

fn restore_pinned_routes(path: &Path) -> Result<()> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let mut entries: Vec<PinnedRoute> = serde_json::from_slice(&bytes)?;
    while let Some(entry) = entries.last() {
        // A detached interface takes its scoped routes with it.
        if !entry.scoped_half || interface_index(&entry.interface).is_ok() {
            match entry.command("get") {
                Ok(info) if entry.matches(&info) => {
                    entry.command("delete")?;
                }
                Ok(_) => (),
                Err(error) if error.to_string().contains("not in table") => (),
                Err(error) => return Err(error),
            }
        }
        entries.pop();
        // Never revisit a completed entry if a subsequent deletion needs a retry.
        if !entries.is_empty() {
            settings::write_journal(path, &serde_json::to_vec(&entries)?)?;
        }
    }
    fs::remove_file(path)?;
    Ok(())
}

struct NodeRoutes(PathBuf);

impl NodeRoutes {
    fn add(&self, pinned: &mut Vec<PinnedRoute>, entry: PinnedRoute) -> Result<()> {
        match entry.command("get") {
            Ok(info) if entry.matches(&info) => return Ok(()),
            Ok(_) => (),
            Err(error) if error.to_string().contains("not in table") => (),
            Err(error) => return Err(error),
        }
        pinned.push(entry);
        settings::write_journal(&self.0, &serde_json::to_vec(pinned)?)?;
        if let Err(error) = pinned.last().unwrap().command("add") {
            pinned.pop();
            settings::write_journal(&self.0, &serde_json::to_vec(pinned)?)?;
            return Err(error);
        }
        Ok(())
    }
}

impl Drop for NodeRoutes {
    fn drop(&mut self) {
        let _ = restore_pinned_routes(&self.0);
    }
}

impl Routes {
    fn add(&mut self, family: &'static str, prefix: &'static str) -> Result<()> {
        route(&[
            "-n",
            "add",
            family,
            "-net",
            prefix,
            "-interface",
            &self.interface,
        ])?;
        self.prefixes.push((family, prefix));
        Ok(())
    }

    fn clear(&mut self) -> Result<()> {
        let mut failed = Vec::new();
        let mut remaining = Vec::new();
        for (family, prefix) in self.prefixes.drain(..).rev() {
            let result = owns_tun_prefix(family, prefix, &self.interface).and_then(|ours| {
                if ours {
                    route(&[
                        "-n",
                        "delete",
                        family,
                        "-net",
                        prefix,
                        "-interface",
                        &self.interface,
                    ])?;
                }
                Ok(())
            });
            if let Err(error) = result
                && !error.to_string().contains("not in table")
            {
                failed.push(error.to_string());
                remaining.push((family, prefix));
            }
        }
        remaining.reverse();
        self.prefixes = remaining;
        ensure!(
            failed.is_empty(),
            "撤销 macOS 路由失败：{}",
            failed.join("；")
        );
        Ok(())
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        let _ = self.clear();
    }
}

struct Tun {
    dns: settings::TemporaryDns,
    routes: Routes,
    nodes: NodeRoutes,
    device: tun_rs::SyncDevice,
    ipv4: u32,
    ipv6: Option<u32>,
}

impl Tun {
    fn start(servers: &[IpAddr], mtu: u16, route_journal: PathBuf) -> Result<Self> {
        ensure!(
            !servers.is_empty() && servers.len() <= 2 && (1280..=9000).contains(&mtu),
            "TUN 请求无效"
        );
        let (physical4, physical6) = physical_interfaces()?;
        let nodes = NodeRoutes(route_journal);
        let mut pinned = Vec::new();
        for server in servers
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
        {
            if server.is_loopback() {
                continue;
            }
            let address = server.to_string();
            let info = route_get(&address, server.is_ipv6())?;
            let interface = get_field(&info, "interface:").context("找不到节点出口")?;
            ensure!(!interface.starts_with("utun"), "节点流量已被其他 VPN 接管");
            if get_field(&info, "flags:")
                .is_some_and(|flags| flags.contains("HOST") && flags.contains("STATIC"))
            {
                continue;
            }
            if let Some(gateway) = get_field(&info, "gateway:")
                && gateway
                    .split('%')
                    .next()
                    .is_some_and(|ip| ip.parse::<IpAddr>().is_ok())
            {
                nodes.add(
                    &mut pinned,
                    PinnedRoute {
                        destination: server,
                        gateway: gateway.to_owned(),
                        interface: interface.to_owned(),
                        scoped_half: false,
                    },
                )?;
            }
        }
        let device = tun_rs::DeviceBuilder::new()
            .associate_route(false)
            .ipv4(
                TUN_IPV4,
                TUN_PREFIX,
                Some(std::net::Ipv4Addr::new(198, 18, 1, 2)),
            )
            .ipv6("fd57:4741:434c::1", 64)
            .mtu(mtu)
            .build_sync()
            .context("创建 macOS utun 设备失败")?;
        let name = device.name()?;
        let mut routes = Routes {
            interface: name.clone(),
            prefixes: Vec::new(),
        };
        for (family, prefix, probe) in TUN_PREFIXES {
            routes.add(family, prefix)?;
            let physical = if family == "-inet" {
                Some(&physical4)
            } else {
                physical6.as_ref()
            };
            if let Some(egress) = physical {
                let interface = egress.interface.as_str();
                let gateway = egress.gateway.as_str();
                nodes.add(
                    &mut pinned,
                    PinnedRoute {
                        destination: prefix.trim_end_matches("/1").parse()?,
                        gateway: gateway.to_owned(),
                        interface: interface.to_owned(),
                        scoped_half: true,
                    },
                )?;
                let scoped = route(&["-n", "get", family, "-ifscope", interface, probe])?;
                ensure!(
                    get_field(&scoped, "interface:") == Some(interface),
                    "{probe} 无法通过绑定的物理网卡直连"
                );
            }
            // An existing node host route legitimately wins over the half-default.
            if !servers.contains(&probe.parse::<IpAddr>()?) {
                ensure!(
                    route_interface(probe, family == "-inet6")? == name,
                    "{probe} 的 macOS TUN 路由未生效"
                );
            }
        }
        for server in servers.iter().filter(|ip| !ip.is_loopback()) {
            ensure!(
                route_interface(&server.to_string(), server.is_ipv6())? != name,
                "远端节点路由会回到 TUN"
            );
        }
        let dns = settings::TemporaryDns::install(&name)?;
        Ok(Self {
            dns,
            routes,
            nodes,
            device,
            ipv4: physical4.index,
            ipv6: physical6.map(|gateway| gateway.index),
        })
    }

    fn finish(self) -> Result<()> {
        let Self {
            dns,
            mut routes,
            nodes,
            device,
            ..
        } = self;
        drop(dns);
        let restore = routes.clear();
        drop(device);
        restore.and(restore_pinned_routes(&nodes.0))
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

    // The helper runs synchronously. Isolating scripts by thread allows parallel tests
    // to verify real journal writes and cleanup ordering without changing host routes.
    type RouteStep = (String, Result<String>);
    thread_local! {
        static COMMANDS: std::cell::RefCell<Option<std::collections::VecDeque<RouteStep>>> = const { std::cell::RefCell::new(None) };
    }

    pub(super) fn mock_route(args: &[&str]) -> Option<Result<String>> {
        COMMANDS.with_borrow_mut(|commands| {
            let commands = commands.as_mut()?;
            let actual = args.join(" ");
            Some(match commands.pop_front() {
                Some((expected, result)) if expected == actual => result,
                Some((expected, _)) => panic!("expected {expected}, got {actual}"),
                None => Err(anyhow!("unexpected route command: {actual}")),
            })
        })
    }

    fn scripted(steps: Vec<RouteStep>, run: impl FnOnce()) {
        COMMANDS.set(Some(steps.into()));
        run();
        assert!(COMMANDS.take().unwrap().is_empty(), "unused route commands");
    }

    #[test]
    fn capture_routes_only_delete_owned_unscoped_halves() {
        for (family, prefix, _) in TUN_PREFIXES {
            let network = prefix.trim_end_matches("/1");
            let dest = if network == "0.0.0.0" {
                "default"
            } else {
                network
            };
            let mask = if family == "-inet" {
                "128.0.0.0"
            } else {
                "8000::"
            };
            let owned = format!(
                "destination: {dest}\nmask: {mask}\ninterface: utun4\nflags: <UP,DONE,STATIC,PRCLONING>"
            );
            for (info, delete) in [
                (owned.clone(), true),
                (owned.replace("utun4", "utun5"), false),
                (owned.replace("STATIC", "STATIC,IFSCOPE"), false),
                (
                    owned.replace(&format!("mask: {mask}"), "mask: default"),
                    false,
                ),
                (owned.replace("STATIC", "HOST"), false),
            ] {
                let mut steps = vec![(format!("-n get {family} -net {prefix}"), Ok(info))];
                if delete {
                    steps.push((
                        format!("-n delete {family} -net {prefix} -interface utun4"),
                        Ok(String::new()),
                    ));
                }
                scripted(steps, || {
                    let mut routes = Routes {
                        interface: "utun4".into(),
                        prefixes: vec![(family, prefix)],
                    };
                    routes.clear().unwrap();
                    assert!(routes.prefixes.is_empty());
                });
            }
        }
    }

    #[test]
    fn partial_install_and_failed_recovery_preserve_the_journal() {
        let dir = SocketDirectory::create().unwrap();
        let path = dir.0.join("routes.json");
        let make_entry = |ip: &str| PinnedRoute {
            destination: ip.parse().unwrap(),
            gateway: "192.0.2.1".into(),
            interface: "lo0".into(),
            scoped_half: false,
        };
        let get = |addr| format!("-n get -inet -host {addr}");
        let change = |action, addr| format!("-n {action} -inet -host {addr} 192.0.2.1");
        let a = "192.0.2.2";
        let b = "192.0.2.3";
        let owned = format!(
            "destination: {a}\ngateway: 192.0.2.1\ninterface: lo0\nflags: <UP,STATIC,HOST>"
        );
        scripted(
            vec![
                (get(a), Err(anyhow!("not in table"))),
                (change("add", a), Ok(String::new())),
                (get(b), Err(anyhow!("not in table"))),
                (change("add", b), Err(anyhow!("add failed"))),
                (get(a), Ok(owned.clone())),
                (change("delete", a), Err(anyhow!("delete failed"))),
            ],
            || {
                let guard = NodeRoutes(path.clone());
                let mut entries = Vec::new();
                guard.add(&mut entries, make_entry(a)).unwrap();
                assert!(guard.add(&mut entries, make_entry(b)).is_err());
                drop(guard);
                let saved: Vec<PinnedRoute> =
                    serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
                assert_eq!(saved.len(), 1);
                assert_eq!(saved[0].destination, make_entry(a).destination);
            },
        );
        scripted(
            vec![(get(a), Err(anyhow!("routing socket read failed")))],
            || {
                assert!(restore_pinned_routes(&path).is_err());
                assert!(path.exists());
            },
        );
        scripted(
            vec![
                (get(a), Ok(owned)),
                (change("delete", a), Ok(String::new())),
            ],
            || {
                restore_pinned_routes(&path).unwrap();
                assert!(!path.exists());
                restore_pinned_routes(&path).unwrap();
            },
        );
    }

    #[test]
    fn resumed_recovery_skips_completed_and_replaced_scoped_routes() {
        let dir = SocketDirectory::create().unwrap();
        let path = dir.0.join("routes.json");
        let entry = |address: &str| PinnedRoute {
            destination: address.parse().unwrap(),
            gateway: "fe80::1%lo0".into(),
            interface: "lo0".into(),
            scoped_half: true,
        };
        fs::write(
            &path,
            serde_json::to_vec(&[entry("::"), entry("8000::")]).unwrap(),
        )
        .unwrap();
        let observed = |destination| {
            format!(
                "destination: {destination}\nmask: 8000::\ngateway: fe80::1%lo0\ninterface: lo0\nflags: <UP,STATIC,GATEWAY,IFSCOPE>"
            )
        };
        scripted(
            vec![
                (
                    "-n get -inet6 -net -ifscope lo0 8000::/1".into(),
                    Ok(observed("8000::")),
                ),
                (
                    "-n delete -inet6 -net -ifscope lo0 8000::/1 fe80::1%lo0".into(),
                    Ok(String::new()),
                ),
                (
                    "-n get -inet6 -net -ifscope lo0 ::/1".into(),
                    Err(anyhow!("routing socket unavailable")),
                ),
            ],
            || {
                assert!(restore_pinned_routes(&path).is_err());
            },
        );
        let saved: Vec<PinnedRoute> = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].destination, entry("::").destination);
        scripted(
            vec![(
                "-n get -inet6 -net -ifscope lo0 ::/1".into(),
                Ok(observed("::").replace("interface: lo0", "interface: en1")),
            )],
            || {
                restore_pinned_routes(&path).unwrap();
                assert!(!path.exists());
            },
        );
    }

    #[test]
    fn legacy_recovery_skips_route_after_gateway_replacement() {
        let dir = SocketDirectory::create().unwrap();
        let path = dir.0.join("routes.json");
        fs::write(
            &path,
            r#"[{"server":"203.0.113.5","gateway":"192.0.2.1","interface":"lo0"}]"#,
        )
        .unwrap();
        scripted(vec![("-n get -inet -host 203.0.113.5".into(),
            Ok("destination: 203.0.113.5\ngateway: 192.0.2.10\ninterface: lo0\nflags: <UP,HOST,STATIC>".into()))],
            || { restore_pinned_routes(&path).unwrap(); assert!(!path.exists()); });
    }

    #[test]
    fn route_get_rejects_zero_exit_with_diagnostic_or_missing_record() {
        use std::os::unix::process::ExitStatusExt;
        for diagnostic in [
            "route: writing to routing socket: not in table",
            "read from routing socket",
            "",
        ] {
            let output = std::process::Output {
                status: std::process::ExitStatus::from_raw(0),
                stdout: Vec::new(),
                stderr: diagnostic.as_bytes().to_vec(),
            };
            assert!(parse_route_output(&["-n", "get"], output).is_err());
        }
    }

    #[test]
    fn scoped_cleanup_requires_matching_prefix_scope_and_gateway() {
        let entry = PinnedRoute {
            destination: "0.0.0.0".parse().unwrap(),
            gateway: "192.168.1.1".into(),
            interface: "en1".into(),
            scoped_half: true,
        };
        let route = "destination: default\nmask: 128.0.0.0\ngateway: 192.168.1.1\ninterface: en1\nflags: <UP,GATEWAY,STATIC,IFSCOPE>";
        assert!(entry.matches(route));
        assert!(!entry.matches(&route.replace(",IFSCOPE", "")));
        assert!(!entry.matches(&route.replace("128.0.0.0", "default")));
        assert!(!entry.matches(&route.replace("192.168.1.1", "192.168.2.1")));
        let legacy: PinnedRoute = serde_json::from_str(
            r#"{"server":"1.2.3.4","gateway":"192.168.1.1","interface":"en1"}"#,
        )
        .unwrap();
        assert!(!legacy.scoped_half);
    }

    #[test]
    fn tun_subnet_uses_its_own_directed_broadcast() {
        assert_eq!(TUN_BROADCAST, std::net::Ipv4Addr::new(198, 18, 1, 3));
    }

    #[test]
    fn handshake_preserves_frames_and_passes_owned_device() {
        let (mut send, mut receive) = UnixStream::pair().unwrap();
        let (mut data_peer, data) = UnixStream::pair().unwrap();
        send_frame(
            &mut send,
            &Reply::Tun(Network {
                name: "utun8".into(),
                ipv4: 4,
                ipv6: None,
            }),
        )
        .unwrap();
        let identity = File::from(OwnedFd::from(data.try_clone().unwrap()))
            .metadata()
            .unwrap();
        send_device(&send, &data).unwrap();
        drop(data);

        let Reply::Tun(device) = read_frame(&mut receive).unwrap() else {
            panic!("missing TUN response")
        };
        assert_eq!(device.name, "utun8");
        let fd = receive_device(&receive).unwrap();
        assert_ne!(
            unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        data_peer.write_all(b"test device").unwrap();
        let mut data = File::from(fd);
        let received = data.metadata().unwrap();
        assert_eq!(
            (received.mode(), received.ino(), received.dev()),
            (identity.mode(), identity.ino(), identity.dev()),
            "transferred descriptor identity"
        );
        let mut bytes = [0; 11];
        data.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"test device");
    }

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
