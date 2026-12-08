mod debounce;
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
    tracing::info!(
        socket = %path.display(),
        executable = %executable.display(),
        digest = %digest,
        "macOS 一次性网络助手：已监听授权套接字，等待管理员授权"
    );
    // 在 root 拥有的目录里核对复制出来的可执行文件，然后再运行它。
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
            tracing::debug!(
                status = %output.status,
                stderr = %String::from_utf8_lossy(&output.stderr).trim(),
                "macOS 一次性网络助手：osascript 授权命令已返回"
            );
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                if stderr.contains("-128") {
                    tracing::warn!("macOS 一次性网络助手：用户取消了管理员授权");
                    bail!("已取消 macOS 管理员授权");
                }
                tracing::error!(stderr = %stderr.trim(), "macOS 一次性网络助手：授权命令失败");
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
    tracing::info!("macOS 一次性网络助手：已连接并通过身份校验");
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
        _ = shutdown.changed() => {
            tracing::debug!("macOS 游戏加速：连接被取消");
            return ResidentConnect::Cancelled;
        }
        result = connect => match result {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                tracing::debug!(%error, "macOS 游戏加速：控制套接字连接失败，回退一次性授权");
                return ResidentConnect::Fallback;
            }
            Err(_) => {
                tracing::debug!(
                    timeout_ms = resident::CONNECT_TIMEOUT.as_millis() as u64,
                    "macOS 游戏加速：控制套接字连接超时，回退一次性授权"
                );
                return ResidentConnect::Fallback;
            }
        },
    };
    if let Err(error) = check_peer(&stream, 0, None) {
        tracing::warn!(%error, "macOS 游戏加速：对端身份校验失败，回退一次性授权");
        return ResidentConnect::Fallback;
    }
    tracing::debug!("macOS 游戏加速：已连接并通过身份校验");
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
            tracing::debug!("macOS 游戏加速：安装授权被取消");
            authorization.abort();
            return Ok(false);
        }
        result = &mut authorization => result??,
    };
    tracing::debug!(
        status = %output.status,
        stderr = %String::from_utf8_lossy(&output.stderr).trim(),
        "macOS 游戏加速：安装授权命令已返回"
    );
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("-128") {
            tracing::warn!("macOS 游戏加速：用户取消了管理员授权");
            bail!("已取消 macOS 管理员授权");
        }
        tracing::error!(stderr = %stderr.trim(), "macOS 游戏加速：安装授权命令失败");
        bail!("无法安装 macOS 游戏加速：{}", stderr.trim());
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
            tracing::debug!("macOS 游戏加速：等待控制套接字时被取消");
            return ResidentWait::Cancelled;
        }
        let (marker_exists, socket_alive) = resident::probe_resident().await;
        tracing::trace!(
            marker_exists,
            socket_alive,
            "macOS 游戏加速：等待控制套接字"
        );
        if marker_exists && socket_alive {
            tracing::info!("macOS 游戏加速：控制套接字已就绪");
            return ResidentWait::Ready;
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            tracing::warn!(
                marker_exists,
                socket_alive,
                budget_ms = budget.as_millis() as u64,
                "macOS 游戏加速：等待控制套接字超时"
            );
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
        tracing::debug!("macOS 网络接管：请求在开始前已被取消");
        return Ok(None);
    }
    tracing::info!(
        mode = ?mode,
        %listen,
        servers = ?servers,
        mtu,
        "macOS 网络接管：开始获取特权网络助手"
    );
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
    tracing::info!(
        executable = %exe_str,
        current_digest = %current_digest,
        installed_digest = ?installed_digest,
        marker_exists,
        socket_alive,
        "macOS 网络接管：常驻服务探测结果"
    );
    if *shutdown.borrow() {
        tracing::debug!("macOS 网络接管：探测后请求已被取消");
        return Ok(None);
    }
    let action = resident::decide_resident_action(
        marker_exists,
        socket_alive,
        installed_digest.as_deref(),
        &current_digest,
    );
    tracing::info!(?action, "macOS 网络接管：选择的特权路径");
    let stream = match action {
        resident::ResidentAction::ConnectResident => {
            match connect_resident_helper(&mut shutdown).await {
                ResidentConnect::Connected(stream) => stream,
                ResidentConnect::Cancelled => return Ok(None),
                ResidentConnect::Fallback => {
                    tracing::warn!("macOS 网络接管：游戏加速不可用，改为一次性授权");
                    let Some(stream) = spawn_oneshot_helper(&mut shutdown).await? else {
                        return Ok(None);
                    };
                    stream
                }
            }
        }
        resident::ResidentAction::SpawnOneshot => {
            tracing::info!("macOS 网络接管：常驻服务未运行，使用一次性授权");
            let Some(stream) = spawn_oneshot_helper(&mut shutdown).await? else {
                return Ok(None);
            };
            stream
        }
        resident::ResidentAction::InstallAndConnect => {
            tracing::info!("macOS 网络接管：安装或升级游戏加速");
            let script = resident::build_install_script(&exe_str, &current_digest)?;
            if !run_elevated_script_cancellable(script, &mut shutdown).await? {
                return Ok(None);
            }
            match wait_for_resident_socket(&mut shutdown, Duration::from_secs(5)).await {
                ResidentWait::Ready => match connect_resident_helper(&mut shutdown).await {
                    ResidentConnect::Connected(stream) => stream,
                    ResidentConnect::Cancelled => return Ok(None),
                    ResidentConnect::Fallback => {
                        tracing::warn!("macOS 网络接管：安装后常驻助手仍不可用，改为一次性授权");
                        let Some(stream) = spawn_oneshot_helper(&mut shutdown).await? else {
                            return Ok(None);
                        };
                        stream
                    }
                },
                ResidentWait::Cancelled => return Ok(None),
                ResidentWait::TimedOut => {
                    tracing::warn!("macOS 网络接管：安装后控制套接字未就绪，改为一次性授权");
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
        tracing::debug!("macOS 网络接管：已发送接管请求，等待网络助手应答");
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
        if let Some(device) = &tun {
            tracing::info!(
                interface = %device.name,
                ipv4_index = device.ipv4,
                ipv6_index = ?device.ipv6,
                "macOS 网络接管：已收到 TUN 设备"
            );
        }
        socket.set_nonblocking(true)?;
        Ok((socket, tun))
    });
    // 把请求交给助手之后，即使助手还在装路由时用户取消了，
    // 也要拿着调用方的会话锁直到清理结束。
    let (socket, tun) = handshake.await??;
    tracing::info!("macOS 网络接管：特权网络助手握手完成");
    let lease = Lease {
        socket: tokio::net::UnixStream::from_std(socket)?,
        tun,
    };
    if *shutdown.borrow() {
        tracing::warn!("macOS 网络接管：握手完成后请求已被取消，立即恢复网络设置");
        lease.finish().await?;
        return Ok(None);
    }
    Ok(Some(lease))
}

const LEASE_FINISH_TIMEOUT: Duration = Duration::from_secs(10);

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
        tracing::warn!("macOS 网络助手：控制连接已断开（助手退出或网络服务变更）");
        anyhow!("macOS 网络助手已退出或网络服务已变更")
    }

    pub(crate) async fn finish(self) -> Result<()> {
        self.finish_with_timeout(LEASE_FINISH_TIMEOUT).await
    }

    async fn finish_with_timeout(mut self, timeout: Duration) -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        tracing::info!("macOS 网络恢复：通知网络助手还原路由与系统代理");
        self.tun.take();
        let wait_restore = async {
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
                Reply::Restored => tracing::info!("macOS 网络恢复：网络助手已确认还原"),
                Reply::Error(error) => {
                    tracing::error!(%error, "macOS 网络恢复：网络助手还原失败");
                    bail!("macOS 网络恢复未完成：{error}");
                }
                other => {
                    tracing::error!(reply = ?other, "macOS 网络恢复：网络助手返回了无效的恢复状态");
                    bail!("网络助手返回了无效的恢复状态");
                }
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
        };
        tokio::time::timeout(timeout, wait_restore)
            .await
            .with_context(|| {
                tracing::error!(
                    timeout_secs = timeout.as_secs(),
                    "macOS 网络恢复：等待网络助手确认超时，强行释放本地会话锁"
                );
                format!(
                    "等待 macOS 网络恢复确认超时（超过 {} 秒）",
                    timeout.as_secs()
                )
            })?
    }
}

/// 在 GUI 初始化之前分发，而且只在已授权的网络进程里。
pub fn run_helper(path: &Path, uid: u32, pid: i32) -> Result<()> {
    crate::macos_helper_log::init("helper");
    ensure!(
        unsafe { libc::geteuid() } == 0 && uid != 0 && pid > 1,
        "无效的网络助手身份"
    );
    tracing::info!(
        socket = %path.display(),
        uid,
        pid,
        euid = unsafe { libc::geteuid() },
        "macOS 一次性网络助手：启动"
    );
    let mut socket = UnixStream::connect(path)?;
    check_peer(&socket, uid, Some(pid))?;
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    let request: Request = read_frame(&mut socket)?;
    tracing::info!(request = ?request, "macOS 一次性网络助手：收到接管请求");
    // `run_privileged` 返回前会丢掉恢复锁，这样排队的会话在客户端看到 `Reply::Restored` 之后
    // 能立刻拿到它。
    match run_privileged(&mut socket, request) {
        Ok(()) => {
            tracing::info!("macOS 一次性网络助手：接管流程结束，已发送 Restored");
            send_frame(&mut socket, &Reply::Restored)
        }
        Err(error) => {
            tracing::error!(error = %format!("{error:#}"), "macOS 一次性网络助手：接管失败");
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
            tracing::info!("macOS 游戏加速：收到停止信号，结束服务循环");
            break;
        }
        let mut socket = match incoming {
            Ok(socket) => socket,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                tracing::warn!(%error, "macOS 游戏加速：接受连接失败");
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        if !allow_peer(&socket) {
            tracing::warn!(
                peer_uid = ?peer_uid(&socket).ok(),
                "macOS 游戏加速：拒绝非控制台用户的连接"
            );
            continue;
        }
        if pending.fetch_add(1, Ordering::AcqRel) >= MAX_PENDING_CONNS {
            pending.fetch_sub(1, Ordering::AcqRel);
            tracing::warn!(
                limit = MAX_PENDING_CONNS,
                "macOS 游戏加速：并发连接过多，丢弃新连接"
            );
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
                // 探测连上就立刻断开，不发请求；降到 trace 避免常驻服务轮询刷屏。
                tracing::trace!("macOS 游戏加速：连接未发送请求即断开（探测连接）");
                return;
            };
            tracing::info!(request = ?request, "macOS 游戏加速：收到接管请求");
            if busy_slot
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                tracing::warn!("macOS 游戏加速：已有会话占用，拒绝新的接管请求");
                let _ = send_frame(
                    &mut socket,
                    &Reply::Error("另一 GameAccel 会话正在使用 macOS 网络设置".into()),
                );
                return;
            }
            let busy_guard = BusyGuard(busy_slot);
            drop(_pending);
            let started = std::time::Instant::now();
            let result = handler(&mut socket, request);
            // 在确认完成之前先放开独占的忙碌槽，这样紧接着的下一次会话
            // （切换模式或节点、重连）不会和我们的拆卸抢。
            drop(busy_guard);
            let elapsed_ms = started.elapsed().as_millis() as u64;
            match result {
                Ok(()) => {
                    tracing::info!(elapsed_ms, "macOS 游戏加速：接管会话已结束，网络设置已还原");
                    if let Err(error) = send_frame(&mut socket, &Reply::Restored) {
                        tracing::warn!(%error, "macOS 游戏加速：发送 Restored 应答失败");
                    }
                }
                Err(error) => {
                    tracing::error!(
                        elapsed_ms,
                        error = %format!("{error:#}"),
                        "macOS 游戏加速：接管会话失败"
                    );
                    if let Err(send_error) =
                        send_frame(&mut socket, &Reply::Error(format!("{error:#}")))
                    {
                        tracing::warn!(error = %send_error, "macOS 游戏加速：发送错误应答失败");
                    }
                }
            }
        });
    }
}

/// 在 GUI 初始化之前分发，用来恢复残留的 macOS 代理和路由状态。
pub fn run_restore() -> Result<()> {
    crate::macos_helper_log::init("restore");
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "恢复 macOS 网络设置必须以 root 权限运行"
    );
    tracing::info!("macOS 网络恢复：开始还原遗留的代理与路由");
    let result = restore_leftovers();
    match &result {
        Ok(()) => tracing::info!("macOS 网络恢复：遗留的代理与路由已还原"),
        Err(error) => {
            tracing::error!(error = %format!("{error:#}"), "macOS 网络恢复：还原失败");
        }
    }
    result
}

/// 撤销更早一次会话记下的代理和绑定路由残留。
fn restore_leftovers() -> Result<()> {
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
    tracing::debug!(%script, "macOS 管理员授权：执行 osascript");
    let output = Command::new("/usr/bin/osascript")
        .args(["-e", AUTH_SCRIPT, script])
        .stdin(Stdio::null())
        .output()
        .context("无法调用 osascript 请求管理员授权")?;
    tracing::debug!(
        status = %output.status,
        stderr = %String::from_utf8_lossy(&output.stderr).trim(),
        "macOS 管理员授权：osascript 已返回"
    );
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("-128") {
            tracing::warn!("macOS 管理员授权：用户取消了授权");
            bail!("已取消 macOS 管理员授权");
        }
        tracing::error!(stderr = %stderr.trim(), "macOS 管理员授权：执行失败");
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
    tracing::debug!(
        executable = %exe_str,
        current_digest = %current_digest,
        installed_digest = ?installed_digest,
        "macOS 网络接管：可执行文件摘要"
    );
    Ok((exe_str, current_digest, installed_digest))
}

/// 探测常驻 LaunchDaemon 的状态，包括已安装的助手二进制是否和
/// 当前正在跑的可执行文件的 SHA-256 摘要一致。
pub async fn resident_service_status() -> ResidentServiceStatus {
    let (marker_exists, socket_alive) = resident::probe_resident().await;
    if !marker_exists {
        tracing::debug!("macOS 游戏加速状态：未安装");
        return ResidentServiceStatus::NotInstalled;
    }
    let digests = tokio::task::spawn_blocking(read_executable_digests).await;
    let (current_digest, installed_digest) = match digests {
        Ok(Ok((_, current, installed))) => (current, installed),
        Ok(Err(error)) => {
            tracing::warn!(error = %format!("{error:#}"), "macOS 游戏加速状态：读取摘要失败");
            (String::new(), None)
        }
        Err(error) => {
            tracing::warn!(%error, "macOS 游戏加速状态：摘要任务异常中止");
            (String::new(), None)
        }
    };
    let status = resident::classify_resident_status(
        marker_exists,
        socket_alive,
        installed_digest.as_deref(),
        &current_digest,
    );
    tracing::debug!(
        marker_exists,
        socket_alive,
        installed_digest = ?installed_digest,
        current_digest = %current_digest,
        ?status,
        "macOS 游戏加速状态"
    );
    status
}

/// 用一次 `osascript` 提权，安装或升级常驻 macOS LaunchDaemon。
pub fn install_resident_service() -> Result<()> {
    let executable = std::env::current_exe()?;
    let digest = file_sha256_hex(&executable)?;
    let exe_str = executable.to_str().context("应用路径不是 UTF-8")?;
    tracing::info!(
        executable = %executable.display(),
        digest = %digest,
        "macOS 游戏加速：开始安装或升级"
    );
    let script = resident::build_install_script(exe_str, &digest)?;
    let result = run_elevated_script(&script);
    match &result {
        Ok(()) => tracing::info!("macOS 游戏加速：安装或升级脚本已执行"),
        Err(error) => {
            tracing::error!(error = %format!("{error:#}"), "macOS 游戏加速：安装或升级失败");
        }
    }
    result
}

/// 用一次 `osascript` 提权，卸载常驻 macOS LaunchDaemon。
pub fn uninstall_resident_service() -> Result<()> {
    tracing::info!("macOS 游戏加速：开始卸载");
    let script = resident::build_uninstall_script();
    let result = run_elevated_script(&script);
    match &result {
        Ok(()) => tracing::info!("macOS 游戏加速：卸载脚本已执行"),
        Err(error) => {
            tracing::error!(error = %format!("{error:#}"), "macOS 游戏加速：卸载失败")
        }
    }
    result
}

/// 在 GUI 初始化之前分发，而且只在常驻 LaunchDaemon 进程里。
pub fn run_resident(socket_path: &Path) -> Result<()> {
    crate::macos_helper_log::init("service");
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "常驻 macOS 网络服务必须以 root 权限运行"
    );
    tracing::info!(socket = %socket_path.display(), "macOS 游戏加速：启动");
    restore_leftovers()?;
    tracing::info!("macOS 游戏加速：启动前的遗留网络状态已还原");
    let listener = bind_resident_listener(socket_path, true)?;
    tracing::info!("macOS 游戏加速：已监听控制套接字");
    let stop = Arc::new(AtomicBool::new(false));
    serve_resident(listener, stop, is_console_user_peer, run_privileged);
    tracing::info!("macOS 游戏加速：服务循环已退出");
    Ok(())
}

fn run_privileged(socket: &mut UnixStream, request: Request) -> Result<()> {
    tracing::info!(request = ?request, "macOS 特权网络助手：开始处理接管请求");
    let state = settings::State::lock()?;
    state.restore_proxy()?;
    restore_pinned_routes(&state.route_journal())?;
    tracing::debug!("macOS 特权网络助手：上一会话的代理与路由已还原");
    let service = settings::primary_service()?;
    tracing::info!(service = %service, "macOS 特权网络助手：当前主网络服务");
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
            tracing::info!(
                interface = %name,
                ipv4_index = tun.ipv4,
                ipv6_index = ?tun.ipv6,
                "macOS 特权网络助手：TUN 已就绪并已移交设备，等待会话结束"
            );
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
            tracing::info!(%listen, guard, "macOS 特权网络助手：系统代理已开启，等待会话结束");
            let run = send_frame(socket, &Reply::Proxy)
                .map(|()| wait_for_stop(socket, &service, None, proxy_guard));
            let restored = state.restore_proxy();
            run.and(restored)?;
        }
    }
    tracing::info!("macOS 特权网络助手：接管请求处理完成");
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
    let mut watch_debounce = debounce::StopWatchDebounce::default();
    tracing::debug!(
        service,
        tun = ?tun,
        proxy_guard = proxy_guard.is_some(),
        "macOS 特权网络助手：等待客户端结束或网络变更"
    );
    loop {
        match socket.read(&mut byte) {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                let current_service = settings::primary_service().ok();
                let service_ok = current_service.as_deref() == Some(service);
                if watch_debounce.observe_primary_service(service_ok) {
                    tracing::info!(
                        service,
                        current = ?current_service,
                        streak = watch_debounce.service_mismatch_streak(),
                        "macOS 特权网络助手：主网络服务连续变更，结束接管"
                    );
                    break;
                } else if !service_ok {
                    tracing::warn!(
                        service,
                        current = ?current_service,
                        streak = watch_debounce.service_mismatch_streak(),
                        "macOS 特权网络助手：主网络服务单次抖动，等待下一次确认"
                    );
                }
                if let Some(name) = tun {
                    let routes_ok = TUN_PREFIXES.iter().all(|(family, prefix, _)| {
                        owns_tun_prefix(family, prefix, name).unwrap_or(false)
                    });
                    if watch_debounce.observe_tun_routes(routes_ok) {
                        tracing::warn!(
                            interface = name,
                            streak = watch_debounce.tun_route_lost_streak(),
                            "macOS 特权网络助手：TUN 路由连续丢失归属，结束接管"
                        );
                        break;
                    } else if !routes_ok {
                        tracing::warn!(
                            interface = name,
                            streak = watch_debounce.tun_route_lost_streak(),
                            "macOS 特权网络助手：TUN 路由检查单次异常，等待下一次确认"
                        );
                    }
                }
                if let Some((state, applied)) = proxy_guard {
                    guard_ticks = guard_ticks.wrapping_add(1);
                    // 大约每 10 秒查一次（5 次乘 2 秒超时节拍），并在稍后跑 `restore_proxy` 的同一条线程上
                    // 同步重新套上，消除任何恢复竞争。
                    if guard_ticks.is_multiple_of(5) {
                        match state.ensure_proxy_applied(service, applied) {
                            Ok(()) => {
                                tracing::debug!(
                                    guard_ticks,
                                    "macOS 系统代理守护：已核对当前系统代理"
                                );
                            }
                            Err(error) => {
                                tracing::warn!(
                                    error = %format!("{error:#}"),
                                    "macOS 系统代理守护：重新应用系统代理失败"
                                );
                            }
                        }
                    }
                }
            }
            _ => {
                tracing::info!("macOS 特权网络助手：客户端连接已关闭，开始还原网络设置");
                break;
            }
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

        // 两次背靠背的会话，既验证探测的韧性，也验证 `busy` 在 `Reply::Restored` 到达客户端之前已经放开。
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

    #[tokio::test]
    async fn ending_a_lease_times_out_if_helper_stalls() {
        let (socket, _helper) = tokio::net::UnixStream::pair().unwrap();
        let lease = Lease { socket, tun: None };
        let err = lease
            .finish_with_timeout(Duration::from_millis(80))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("超时"),
            "unexpected error: {err:#}"
        );
    }
}
