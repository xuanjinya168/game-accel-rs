//! Small shared UDP socket helpers used by both the client data plane (TUN direct UDP)
//! and the server NAT / Hysteria2 UDP relays:
//!
//! - [`disable_udp_connreset`]: sets `SIO_UDP_CONNRESET = FALSE` on Windows forwarding UDP
//!   sockets (checking `WSAIoctl`'s return code) so ICMP Port Unreachable never poisons
//!   `recv_from` with `WSAECONNRESET` (10054).
//! - [`RecvErrorTracker`]: absorbs isolated per-datagram `recv_from` errors while terminating
//!   the receive loop on a sustained error streak so the next outbound packet rebuilds the
//!   session instead of keeping a broken socket alive forever.
//! - [`is_recoverable_recv_error`]: classifies per-datagram `recv_from` errors.
//! - [`try_send_to`]: a truly non-blocking `send_to` that never awaits socket writability,
//!   so one saturated per-flow socket can never stall a shared dispatch loop.
//! - [`tune_socket_buffers`]: sets `SO_RCVBUF` / `SO_SNDBUF`, reads the effective values
//!   back and warns when the kernel silently clamped them (e.g. Linux `rmem_max`).

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use tracing::{debug, warn};

static WOULD_BLOCK_DROPS: AtomicU64 = AtomicU64::new(0);
static SEND_ERRORS: AtomicU64 = AtomicU64::new(0);

/// Whether a UDP `recv_from` error is transient for an unconnected per-flow socket, i.e.
/// the receive loop must keep running instead of silently going deaf (one-way black hole).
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
        // Windows: WSAEMSGSIZE, WSAENETRESET, WSAECONNRESET, WSAECONNREFUSED,
        // WSAENETUNREACH, WSAEHOSTUNREACH, WSAETIMEDOUT (ICMP-driven, per-datagram).
        #[cfg(windows)]
        Some(10040 | 10052 | 10054 | 10061 | 10051 | 10065 | 10060) => true,
        // `EHOSTUNREACH` / `ENETUNREACH` / `EMSGSIZE` arrive as per-datagram ICMP signals but have
        // no stable `ErrorKind`, and their numbers are not portable: Linux uses 113/101/90 while
        // the macOS (BSD) values are 65/51/40. Matching the Linux numbers on macOS made every such
        // error abort the receive loop on the first occurrence.
        // `ECONNREFUSED` is intentionally absent: it already maps to `ErrorKind::ConnectionRefused`.
        #[cfg(target_os = "macos")]
        Some(code) => matches!(code, 65 | 51 | 40),
        #[cfg(all(unix, not(target_os = "macos")))]
        Some(code) => matches!(code, 113 | 101 | 90),
        _ => false,
    }
}

/// Maximum consecutive recoverable `recv_from` errors tolerated on a forwarding UDP socket
/// before its receive loop exits so the next outbound datagram rebuilds a fresh session.
/// Sporadic ICMP / oversized datagrams (`< MAX_CONSECUTIVE_RECV_ERRORS`) are absorbed and
/// cleared as soon as a valid datagram arrives.
pub const MAX_CONSECUTIVE_RECV_ERRORS: u32 = 8;

/// Decision returned by [`RecvErrorTracker`] on a `recv_from` error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecvErrorAction {
    /// Sporadic transient error: keep receiving on the existing socket.
    Continue,
    /// Non-recoverable error or sustained error streak: exit the receive loop so the session
    /// is evicted and rebuilt on the next outbound packet.
    AbortSession,
}

/// Per-socket consecutive receive-error tracker for UDP forwarding loops.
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

/// Disable Windows Winsock `SIO_UDP_CONNRESET` (`FALSE`) on an unconnected forwarding UDP
/// socket so an ICMP Port Unreachable for one destination never queues a `WSAECONNRESET`
/// (`10054`) failure on `recv_from`. Always checks `WSAIoctl`'s return value.
#[cfg(windows)]
pub fn disable_udp_connreset<S: std::os::windows::io::AsRawSocket>(sock: &S) -> io::Result<()> {
    // IOC_IN (0x8000_0000) | IOC_VENDOR (0x1800_0000) | 12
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
    // SAFETY: `sock` is a valid socket handle owned/borrowed by caller; `enable` and
    // `bytes_returned` are live 4-byte stack locals for this synchronous ioctl.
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

/// Outcome of a non-blocking UDP send.
#[derive(Debug)]
pub enum TrySend {
    Sent(usize),
    /// The kernel send buffer is full; the datagram was dropped (UDP semantics).
    WouldBlock,
    Failed(io::Error),
}

/// Non-blocking `send_to` straight on the OS socket.
///
/// Unlike `tokio::net::UdpSocket::try_send_to` this does not consult tokio's cached write
/// readiness (which is still empty right after socket creation and would spuriously drop the
/// very first datagram of every new flow); unlike `send_to().await` it never parks the caller
/// when the socket buffer is full. A full buffer just drops this datagram.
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

/// Total datagrams dropped by [`try_send_to`] because a socket send buffer was full.
pub fn would_block_drops() -> u64 {
    WOULD_BLOCK_DROPS.load(Ordering::Relaxed)
}

/// Total non-`WouldBlock` send failures seen by [`try_send_to`].
pub fn send_errors() -> u64 {
    SEND_ERRORS.load(Ordering::Relaxed)
}

/// `true` when the effective kernel buffer is clearly smaller than requested (< 50%).
pub fn buffer_is_clamped(requested: usize, effective: usize) -> bool {
    effective.saturating_mul(2) < requested
}

/// Effective socket buffer sizes after [`tune_socket_buffers`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufferReport {
    pub recv: Option<usize>,
    pub send: Option<usize>,
    pub recv_clamped: bool,
    pub send_clamped: bool,
}

/// Request `target` bytes for both `SO_RCVBUF` and `SO_SNDBUF`, read the effective sizes back,
/// and `warn!` when a set call fails or the kernel clamps the value below half of `target`
/// (Linux: raise `net.core.rmem_max` / `wmem_max`). Set `quiet` for high-churn per-flow
/// sockets so the warning is emitted at most once per process.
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
        // macOS (BSD) errno values, which differ from Linux and must stay recoverable.
        #[cfg(target_os = "macos")]
        for code in [65, 51, 40] {
            assert!(
                is_recoverable_recv_error(&io::Error::from_raw_os_error(code)),
                "{code}"
            );
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        for code in [113, 101, 90] {
            assert!(
                is_recoverable_recv_error(&io::Error::from_raw_os_error(code)),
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
        // The very first send on a freshly created socket must not be dropped.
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
        // Valid datagram resets the streak -> subsequent sporadic errors still continue.
        tracker.on_ok();
        assert_eq!(tracker.streak(), 0);
        for _ in 1..MAX_CONSECUTIVE_RECV_ERRORS {
            assert_eq!(tracker.on_err(&transient), RecvErrorAction::Continue);
        }
        // Reaching the consecutive limit aborts the session so it gets rebuilt.
        assert_eq!(tracker.on_err(&transient), RecvErrorAction::AbortSession);

        // Non-recoverable errors abort immediately on the first occurrence.
        let mut fresh = RecvErrorTracker::new();
        let fatal = io::Error::from(io::ErrorKind::InvalidInput);
        assert_eq!(fresh.on_err(&fatal), RecvErrorAction::AbortSession);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn sio_udp_connreset_checks_return_value_and_suppresses_10054() {
        // 1. Calling `disable_udp_connreset` on a TCP socket must return a Winsock error,
        //    proving `WSAIoctl`'s return code is genuinely checked.
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(
            disable_udp_connreset(&tcp).is_err(),
            "SIO_UDP_CONNRESET on a TCP socket must fail and propagate the error"
        );

        // 2. Pick a guaranteed-closed UDP port on loopback.
        let closed_port = {
            let tmp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            tmp.local_addr().unwrap()
        };
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let std_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        std_sock.set_nonblocking(true).unwrap();
        disable_udp_connreset(&std_sock).expect("SIO_UDP_CONNRESET = FALSE must succeed on UDP");
        let sock = tokio::net::UdpSocket::from_std(std_sock).unwrap();

        // Blast closed port repeatedly -> without SIO_UDP_CONNRESET=FALSE, Windows queues
        // WSAECONNRESET (10054) on `sock.recv_from`. With it disabled, zero 10054s arrive
        // and the real peer reply comes through cleanly.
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
