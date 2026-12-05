//! DIRECT outbound sockets that never loop back into our own TUN.
//!
//! With TUN mode on, the half-default routes send everything into the virtual NIC,
//! including our own "direct" connections. Like sing-box/Clash `auto-detect-interface`,
//! direct sockets are pinned to the physical interface with `IP_UNICAST_IF` (Windows),
//! so no per-prefix routing table entries are needed for split routing.

use protocol::frame::TargetAddr;
use protocol::happy_eyeballs::{HAPPY_EYEBALLS_DELAY, connect_happy_eyeballs_with};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

fn configure_direct_tcp(tcp: &TcpStream) {
    let _ = tcp.set_nodelay(true);
    let sock = socket2::SockRef::from(tcp);
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15));
    let _ = sock.set_tcp_keepalive(&ka);
}

async fn connect_tcp_with_interface(
    addr: SocketAddr,
    interface: Option<u32>,
) -> io::Result<TcpStream> {
    let sock = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    if addr.is_ipv4()
        && !addr.ip().is_loopback()
        && let Some(idx) = interface
    {
        pin_v4(&sock, idx)?;
    }
    #[cfg(target_os = "macos")]
    if addr.is_ipv6()
        && !addr.ip().is_loopback()
        && let Some(idx) = interface
    {
        macos_pin(&sock, true, idx)?;
    }
    let stream = sock.connect(addr).await?;
    configure_direct_tcp(&stream);
    Ok(stream)
}

#[derive(Debug, Default)]
pub struct DirectDialer {
    /// Physical IPv4 interface index to pin direct sockets to; 0 = unpinned (TUN off).
    if4: AtomicU32,
    #[cfg(target_os = "macos")]
    if6: AtomicU32,
}

impl DirectDialer {
    pub fn set_interface(&self, if_index: Option<u32>) {
        self.if4.store(if_index.unwrap_or(0), Ordering::Relaxed);
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn set_ipv6_interface(&self, if_index: Option<u32>) {
        self.if6.store(if_index.unwrap_or(0), Ordering::Relaxed);
    }

    fn interface_for(&self, _address: SocketAddr) -> Option<u32> {
        #[cfg(target_os = "macos")]
        if _address.is_ipv6() {
            let index = self.if6.load(Ordering::Relaxed);
            if index != 0 {
                return Some(index);
            }
        }
        self.interface()
    }

    pub fn interface(&self) -> Option<u32> {
        match self.if4.load(Ordering::Relaxed) {
            0 => None,
            i => Some(i),
        }
    }

    /// Connect to one address, pinned to the physical NIC when TUN is active.
    pub async fn connect_tcp(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        connect_tcp_with_interface(addr, self.interface_for(addr)).await
    }

    /// Resolve (OS resolver) and connect within `total` using RFC 8305 Happy Eyeballs
    /// address racing so a broken IPv6 path falls over to IPv4 in ~200ms instead of stalling.
    pub async fn connect_target(
        &self,
        target: &TargetAddr,
        total: Duration,
    ) -> io::Result<TcpStream> {
        let deadline = Instant::now() + total;
        let addrs: Vec<SocketAddr> = match target {
            TargetAddr::Ip(a) => vec![*a],
            TargetAddr::Domain(h, p) => {
                let mut dedup = Vec::new();
                for addr in tokio::time::timeout(total, tokio::net::lookup_host((h.as_str(), *p)))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dns timed out"))??
                {
                    if !dedup.contains(&addr) {
                        dedup.push(addr);
                    }
                }
                dedup
            }
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "connect timed out"));
        }
        let ipv4 = self.interface();
        #[cfg(target_os = "macos")]
        let ipv6 = std::num::NonZeroU32::new(self.if6.load(Ordering::Relaxed))
            .map(std::num::NonZeroU32::get)
            .or(ipv4);
        #[cfg(not(target_os = "macos"))]
        let ipv6 = None;
        connect_happy_eyeballs_with(addrs, remaining, HAPPY_EYEBALLS_DELAY, move |addr| {
            connect_tcp_with_interface(addr, if addr.is_ipv4() { ipv4 } else { ipv6 })
        })
        .await
    }

    /// Unconnected IPv4 UDP socket for direct traffic, pinned like `connect_tcp` and configured
    /// with `SIO_UDP_CONNRESET = FALSE` on Windows so ICMP Port Unreachable never poisons it.
    pub fn bind_udp_v4(&self) -> io::Result<UdpSocket> {
        let std_sock = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))?;
        protocol::udp::disable_udp_connreset(&std_sock)?;
        std_sock.set_nonblocking(true)?;
        if let Some(idx) = self.interface() {
            pin_v4(&std_sock, idx)?;
        }
        UdpSocket::from_std(std_sock)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn bind_udp_for(&self, destination: SocketAddr) -> io::Result<UdpSocket> {
        use std::net::Ipv6Addr;
        if destination.is_ipv4() {
            return self.bind_udp_v4();
        }
        let socket = std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))?;
        socket.set_nonblocking(true)?;
        if !destination.ip().is_loopback()
            && let Some(index) = self.interface_for(destination)
        {
            macos_pin(&socket, true, index)?;
        }
        UdpSocket::from_std(socket)
    }
}

#[cfg(windows)]
fn pin_v4<S: std::os::windows::io::AsRawSocket>(sock: &S, if_index: u32) -> io::Result<()> {
    win::set_unicast_if_v4(sock.as_raw_socket(), if_index)
}

#[cfg(target_os = "macos")]
fn pin_v4<S: std::os::fd::AsRawFd>(sock: &S, if_index: u32) -> io::Result<()> {
    macos_pin(sock, false, if_index)
}

#[cfg(target_os = "macos")]
fn macos_pin(sock: &impl std::os::fd::AsRawFd, ipv6: bool, index: u32) -> io::Result<()> {
    let (level, option) = if ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
    } else {
        (libc::IPPROTO_IP, libc::IP_BOUND_IF)
    };
    let result = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            level,
            option,
            (&index as *const u32).cast(),
            size_of::<u32>() as _,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
fn pin_v4<S>(_sock: &S, _if_index: u32) -> io::Result<()> {
    Ok(())
}

/// Interface the OS would use to reach the public internet, queried BEFORE the TUN
/// half-default routes are installed (afterwards it would answer with the TUN itself).
pub fn detect_physical_interface_v4() -> Option<u32> {
    #[cfg(windows)]
    {
        win::best_interface_v4(Ipv4Addr::new(223, 5, 5, 5))
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(windows)]
mod win {
    use std::io;
    use std::net::Ipv4Addr;

    const IPPROTO_IP: i32 = 0;
    const IP_UNICAST_IF: i32 = 31;

    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
        fn WSAGetLastError() -> i32;
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetBestInterface(dw_dest_addr: u32, pdw_best_if_index: *mut u32) -> u32;
    }

    pub fn set_unicast_if_v4(sock: u64, if_index: u32) -> io::Result<()> {
        // For IPv4, IP_UNICAST_IF takes the interface index in NETWORK byte order.
        let value = if_index.to_be();
        // SAFETY: valid socket handle owned by the caller; optval points to 4 live bytes.
        let rc = unsafe {
            setsockopt(
                sock as usize,
                IPPROTO_IP,
                IP_UNICAST_IF,
                &value as *const u32 as *const u8,
                std::mem::size_of::<u32>() as i32,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            // SAFETY: plain thread-local error query.
            Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
        }
    }

    pub fn best_interface_v4(dest: Ipv4Addr) -> Option<u32> {
        let mut index = 0u32;
        // dwDestAddr is an IPAddr (network byte order in memory).
        // SAFETY: `index` is a valid out-pointer for the duration of the call.
        let rc = unsafe { GetBestInterface(u32::from_ne_bytes(dest.octets()), &mut index) };
        (rc == 0 && index != 0).then_some(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pinned_sockets_still_work() {
        let dialer = DirectDialer::default();
        if let Some(idx) = detect_physical_interface_v4() {
            // Pinning to the physical NIC must still allow sending/binding.
            dialer.set_interface(Some(idx));
        }
        let udp = dialer.bind_udp_v4().unwrap();
        assert!(udp.local_addr().unwrap().is_ipv4());

        // Unpinned dial to a loopback listener (pinning to a physical NIC would
        // legitimately prevent reaching loopback, so test that path unpinned).
        dialer.set_interface(None);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let s = dialer
            .connect_target(&TargetAddr::Ip(addr), Duration::from_secs(2))
            .await
            .unwrap();
        assert!(s.nodelay().unwrap());
    }
}
