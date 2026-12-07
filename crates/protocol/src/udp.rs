//! 客户端直连 UDP 和服务端 NAT / Hysteria2 UDP 中继共用的套接字工具：
//! - [`disable_udp_connreset`]：在 Windows 转发用的 UDP 套接字上把 `SIO_UDP_CONNRESET` 设为 `FALSE`
//!   （检查 `WSAIoctl` 的返回值），避免 ICMP 端口不可达把 `recv_from` 污染成 `WSAECONNRESET`（10054）。
//! - [`RecvErrorTracker`]：吃掉零星的单包 `recv_from` 错误；连续错误达到上限就退出接收循环，
//!   让下一个发出的包重建会话，而不是把一只坏套接字一直留着。
//! - [`is_recoverable_recv_error`]：判断一次 `recv_from` 错误是不是单包级别的。
//! - [`try_send_to`]：真正不阻塞的 `send_to`。不会等套接字变得可写，
//!   所以一条流的发送缓冲满了，不会卡住共用的发送循环。
//! - [`tune_socket_buffers`]：设置 `SO_RCVBUF` / `SO_SNDBUF`，读回实际值，
//!   并在内核悄悄把缓冲裁小（例如 Linux 的 `rmem_max`）时打出警告。

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use tracing::{debug, warn};

static WOULD_BLOCK_DROPS: AtomicU64 = AtomicU64::new(0);
static SEND_ERRORS: AtomicU64 = AtomicU64::new(0);

/// 未连接的、按流使用的 UDP 套接字上，这次 `recv_from` 错误是不是暂时的。
/// 暂时的话接收循环必须继续，否则这条流会变成只发不收的黑洞。
pub fn is_recoverable_recv_error(err: &io::Error) -> bool {
    match err.kind() {
        io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionRefused
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::Interrupted
        | io::ErrorKind::WouldBlock
        | io::ErrorKind::TimedOut => return true,
        _ => {}
    }
    match err.raw_os_error() {
        // Windows 错误码：WSAEMSGSIZE、WSAENETRESET、WSAECONNRESET、WSAECONNREFUSED、
        // WSAENETUNREACH、WSAEHOSTUNREACH、WSAETIMEDOUT（由 ICMP 触发，按数据报计）。
        #[cfg(windows)]
        Some(10040 | 10052 | 10054 | 10061 | 10051 | 10065 | 10060) => true,
        // Unix：来自 `IP_RECVERR` 风格 ICMP 错误上报的 ECONNREFUSED / EHOSTUNREACH /
        // ENETUNREACH / EMSGSIZE 也是按数据报计的（Linux 和 macOS 的 errno 数值不同）。
        #[cfg(unix)]
        Some(libc::ECONNREFUSED | libc::EHOSTUNREACH | libc::ENETUNREACH | libc::EMSGSIZE) => true,
        _ => false,
    }
}

/// 转发用 UDP 套接字上，连续可恢复的 `recv_from` 错误最多容忍这么多次，
/// 超过后接收循环退出，下一个发出的数据报会重建一个新会话。
/// 零星的 ICMP 或超大数据报（少于 `MAX_CONSECUTIVE_RECV_ERRORS`）会被吃掉，
/// 一旦收到合法数据报就清零。
pub const MAX_CONSECUTIVE_RECV_ERRORS: u32 = 8;

/// [`RecvErrorTracker`] 在 `recv_from` 出错时返回的决定。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecvErrorAction {
    /// 零星的暂时错误：继续在现有套接字上接收。
    Continue,
    /// 不可恢复的错误，或错误持续成串：退出接收循环，会话被清掉，下一个发出的包会重建。
    AbortSession,
}

/// 按套接字统计连续接收错误，供 UDP 转发循环使用。
#[derive(Debug, Default)]
pub struct RecvErrorTracker {
    streak: u32,
}

impl RecvErrorTracker {
    pub const fn new() -> Self {
        Self { streak: 0 }
    }

    pub fn on_ok(&mut self) {
        self.streak = 0;
    }

    pub fn on_err(&mut self, err: &io::Error) -> RecvErrorAction {
        if !is_recoverable_recv_error(err) {
            return RecvErrorAction::AbortSession;
        }
        self.streak = self.streak.saturating_add(1);
        if self.streak >= MAX_CONSECUTIVE_RECV_ERRORS {
            RecvErrorAction::AbortSession
        } else {
            RecvErrorAction::Continue
        }
    }

    pub fn streak(&self) -> u32 {
        self.streak
    }
}

/// 在未连接的转发 UDP 套接字上关闭 Windows Winsock 的 `SIO_UDP_CONNRESET`（设为 `FALSE`），
/// 避免某一个目的地的 ICMP 端口不可达在 `recv_from` 上排队出 `WSAECONNRESET`（`10054`）。
/// 始终检查 `WSAIoctl` 的返回值。
#[cfg(windows)]
pub fn disable_udp_connreset<S: std::os::windows::io::AsRawSocket>(sock: &S) -> io::Result<()> {
    // 控制码：IOC_IN（0x8000_0000）| IOC_VENDOR（0x1800_0000）| 12
    const SIO_UDP_CONNRESET: u32 = 0x9800_000C;

    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn WSAIoctl(
            s: usize,
            dw_io_control_code: u32,
            lpv_in_buffer: *const u8,
            cb_in_buffer: u32,
            lpv_out_buffer: *mut u8,
            cb_out_buffer: u32,
            lpcb_bytes_returned: *mut u32,
            lp_overlapped: *mut std::ffi::c_void,
            lp_completion_routine: *const std::ffi::c_void,
        ) -> i32;
        fn WSAGetLastError() -> i32;
    }

    let enable: u32 = 0;
    let mut bytes_returned: u32 = 0;
    // SAFETY：`sock` 是调用方拥有或借用的有效套接字句柄；`enable` 和
    // `bytes_returned` 是这次同步 ioctl 期间活着的 4 字节栈变量。
    let rc = unsafe {
        WSAIoctl(
            sock.as_raw_socket() as usize,
            SIO_UDP_CONNRESET,
            &enable as *const u32 as *const u8,
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
            std::ptr::null(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
    }
}

#[cfg(not(windows))]
pub fn disable_udp_connreset<S>(_sock: &S) -> io::Result<()> {
    Ok(())
}

/// 非阻塞 UDP 发送的结果。
#[derive(Debug)]
pub enum TrySend {
    Sent(usize),
    /// 内核发送缓冲已满；这个数据报被丢掉（UDP 语义）。
    WouldBlock,
    Failed(io::Error),
}

/// 直接在操作系统套接字上做非阻塞 `send_to`。
/// 和 `tokio::net::UdpSocket::try_send_to` 不同，这里不看 tokio 缓存的可写状态
/// （套接字刚创建时缓存还是空的，会误丢每条新流的第一个数据报）；
/// 和 `send_to().await` 不同，缓冲满时也不会把调用方挂起。缓冲满就丢掉这个数据报。
pub fn try_send_to(sock: &tokio::net::UdpSocket, payload: &[u8], dst: SocketAddr) -> TrySend {
    let sref = socket2::SockRef::from(sock);
    match sref.send_to(payload, &dst.into()) {
        Ok(n) => TrySend::Sent(n),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
            let n = WOULD_BLOCK_DROPS.fetch_add(1, Ordering::Relaxed) + 1;
            if n == 1 || n.is_multiple_of(1000) {
                debug!("udp send buffer full (dst {dst}); dropped {n} datagrams so far");
            }
            TrySend::WouldBlock
        }
        Err(e) => {
            SEND_ERRORS.fetch_add(1, Ordering::Relaxed);
            TrySend::Failed(e)
        }
    }
}

/// [`try_send_to`] 因为套接字发送缓冲已满而丢掉的数据报总数。
pub fn would_block_drops() -> u64 {
    WOULD_BLOCK_DROPS.load(Ordering::Relaxed)
}

/// [`try_send_to`] 看到的、不是 `WouldBlock` 的发送失败总数。
pub fn send_errors() -> u64 {
    SEND_ERRORS.load(Ordering::Relaxed)
}

/// 实际内核缓冲明显小于请求值（不到 50%）时为 `true`。
pub fn buffer_is_clamped(requested: usize, effective: usize) -> bool {
    effective.saturating_mul(2) < requested
}

/// [`tune_socket_buffers`] 之后的实际套接字缓冲大小。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufferReport {
    pub recv: Option<usize>,
    pub send: Option<usize>,
    pub recv_clamped: bool,
    pub send_clamped: bool,
}

/// 把 `SO_RCVBUF` 和 `SO_SNDBUF` 都请求成 `target` 字节，再读回实际大小。
/// 设置失败，或内核把值裁到 `target` 的一半以下时打 `warn!`
/// （Linux 上需要调高 `net.core.rmem_max` / `wmem_max`）。高周转的按流套接字设 `quiet`，
/// 这样每个进程最多警告一次。
pub fn tune_socket_buffers(
    sock: &socket2::Socket,
    target: usize,
    label: &str,
    quiet: bool,
) -> BufferReport {
    static WARNED_QUIET: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let mut msgs: Vec<String> = Vec::new();

    if let Err(e) = sock.set_recv_buffer_size(target) {
        msgs.push(format!("set SO_RCVBUF={target} failed: {e}"));
    }
    if let Err(e) = sock.set_send_buffer_size(target) {
        msgs.push(format!("set SO_SNDBUF={target} failed: {e}"));
    }
    let recv = sock.recv_buffer_size().ok();
    let send = sock.send_buffer_size().ok();
    let recv_clamped = recv.is_some_and(|v| buffer_is_clamped(target, v));
    let send_clamped = send.is_some_and(|v| buffer_is_clamped(target, v));
    if recv_clamped {
        msgs.push(format!(
            "SO_RCVBUF clamped to {} bytes (requested {target}; raise net.core.rmem_max)",
            recv.unwrap_or(0)
        ));
    }
    if send_clamped {
        msgs.push(format!(
            "SO_SNDBUF clamped to {} bytes (requested {target}; raise net.core.wmem_max)",
            send.unwrap_or(0)
        ));
    }

    if !msgs.is_empty() {
        let emit = !quiet || !WARNED_QUIET.swap(true, Ordering::Relaxed);
        if emit {
            warn!(
                "{label} UDP socket buffer smaller than requested: {}；丢包时请优先排查内核缓冲",
                msgs.join("; ")
            );
        }
    } else {
        debug!(
            "{label} UDP socket buffers: rcv={:?} snd={:?} (requested {target})",
            recv, send
        );
    }

    BufferReport {
        recv,
        send,
        recv_clamped,
        send_clamped,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recoverable_errors_keep_receive_loop_alive() {
        assert!(is_recoverable_recv_error(&io::Error::from(
            io::ErrorKind::ConnectionReset
        )));
        assert!(is_recoverable_recv_error(&io::Error::from(
            io::ErrorKind::Interrupted
        )));
        #[cfg(windows)]
        {
            assert!(is_recoverable_recv_error(&io::Error::from_raw_os_error(
                10054
            )));
            assert!(is_recoverable_recv_error(&io::Error::from_raw_os_error(
                10040
            )));
        }
        // Unix 上按数据报计的 ICMP errno（Linux 和 macOS/BSD 数值不同）必须保持可恢复。
        #[cfg(unix)]
        for code in [
            libc::ECONNREFUSED,
            libc::EHOSTUNREACH,
            libc::ENETUNREACH,
            libc::EMSGSIZE,
        ] {
            assert_eq!(
                RecvErrorTracker::new().on_err(&io::Error::from_raw_os_error(code)),
                RecvErrorAction::Continue,
                "{code}"
            );
        }
        assert!(!is_recoverable_recv_error(&io::Error::from(
            io::ErrorKind::InvalidInput
        )));
    }

    #[test]
    fn clamp_detection_threshold_is_half() {
        assert!(!buffer_is_clamped(8 << 20, 8 << 20));
        assert!(!buffer_is_clamped(8 << 20, 4 << 20));
        assert!(buffer_is_clamped(8 << 20, 425_984));
    }

    #[tokio::test]
    async fn try_send_to_delivers_first_datagram_on_fresh_socket() {
        let rx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // 刚创建的套接字上，第一次发送绝不能被丢掉。
        match try_send_to(&tx, b"hello", rx.local_addr().unwrap()) {
            TrySend::Sent(5) => {}
            other => panic!("unexpected: {other:?}"),
        }
        let mut buf = [0u8; 16];
        let (n, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&buf[..n], b"hello");
    }

    #[test]
    fn recv_error_tracker_absorbs_sporadic_and_aborts_on_sustained_streak() {
        let mut tracker = RecvErrorTracker::new();
        let transient = io::Error::from(io::ErrorKind::ConnectionReset);
        for _ in 1..MAX_CONSECUTIVE_RECV_ERRORS {
            assert_eq!(tracker.on_err(&transient), RecvErrorAction::Continue);
        }
        // 合法数据报会把连续计数清零，之后的零星错误仍然继续。
        tracker.on_ok();
        assert_eq!(tracker.streak(), 0);
        for _ in 1..MAX_CONSECUTIVE_RECV_ERRORS {
            assert_eq!(tracker.on_err(&transient), RecvErrorAction::Continue);
        }
        // 连续错误达到上限就中止会话，让它被重建。
        assert_eq!(tracker.on_err(&transient), RecvErrorAction::AbortSession);

        // 不可恢复的错误第一次出现就立刻中止。
        let mut fresh = RecvErrorTracker::new();
        let fatal = io::Error::from(io::ErrorKind::InvalidInput);
        assert_eq!(fresh.on_err(&fatal), RecvErrorAction::AbortSession);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn sio_udp_connreset_checks_return_value_and_suppresses_10054() {
        // 1. 在 TCP 套接字上调用 `disable_udp_connreset` 必须返回 Winsock 错误，
        //    证明 `WSAIoctl` 的返回码确实被检查了。
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(
            disable_udp_connreset(&tcp).is_err(),
            "SIO_UDP_CONNRESET on a TCP socket must fail and propagate the error"
        );

        // 2. 在回环上挑一个肯定已关闭的 UDP 端口。
        let closed_port = {
            let tmp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            tmp.local_addr().unwrap()
        };
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let std_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        std_sock.set_nonblocking(true).unwrap();
        disable_udp_connreset(&std_sock).expect("SIO_UDP_CONNRESET = FALSE must succeed on UDP");
        let sock = tokio::net::UdpSocket::from_std(std_sock).unwrap();

        // 反复轰已关闭的端口。若没有 SIO_UDP_CONNRESET=FALSE，Windows 会在
        // `sock.recv_from` 上排队 WSAECONNRESET（10054）。关掉之后不应出现 10054，
        // 真正的对端回复能干净地收到。
        for _ in 0..20 {
            sock.send_to(b"probe-closed", closed_port).await.unwrap();
        }
        peer.send_to(b"live-reply", sock.local_addr().unwrap())
            .await
            .unwrap();
        let mut buf = [0u8; 32];
        let (n, src) =
            tokio::time::timeout(std::time::Duration::from_secs(2), sock.recv_from(&mut buf))
                .await
                .unwrap()
                .expect("SIO_UDP_CONNRESET=FALSE must prevent 10054 on recv_from");
        assert_eq!(&buf[..n], b"live-reply");
        assert_eq!(src, peer.local_addr().unwrap());
    }

    #[test]
    fn tune_reports_effective_sizes() {
        let s = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
        let r = tune_socket_buffers(&s, 256 * 1024, "test", true);
        assert!(r.recv.is_some() && r.send.is_some());
    }
}
