//! 直连出站套接字，绝不绕回我们自己的 TUN。
//! TUN 模式开着时，半默认路由会把所有东西送进虚拟网卡，包括我们自己的「直连」。
//! 和 sing-box/Clash 的 `auto-detect-interface` 一样，直连套接字用 `IP_UNICAST_IF`（Windows）
//! 绑到物理接口，分流不需要按前缀写路由表。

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

static ACTIVE_TUN_PHYS_IF4: AtomicU32 = AtomicU32::new(0);
static ACTIVE_TUN_PHYS_IF6: AtomicU32 = AtomicU32::new(0);

/// 记录当前活动 TUN 会话底层的物理出口网卡索引，供测速与切节点重拨绕开 TUN。
pub(crate) fn set_active_tun_physical_interfaces(v4: Option<u32>, v6: Option<u32>) {
    ACTIVE_TUN_PHYS_IF4.store(v4.unwrap_or(0), Ordering::Release);
    ACTIVE_TUN_PHYS_IF6.store(v6.unwrap_or(0), Ordering::Release);
}

/// 清除当前活动 TUN 会话的物理出口网卡记录（TUN 路由撤销后调用）。
pub(crate) fn clear_active_tun_physical_interfaces() {
    ACTIVE_TUN_PHYS_IF4.store(0, Ordering::Release);
    ACTIVE_TUN_PHYS_IF6.store(0, Ordering::Release);
}

/// 返回应绑定的活动物理出口网卡索引；回环地址或 TUN 未启用时返回 `None`。
pub(crate) fn active_tun_physical_interface(addr: SocketAddr) -> Option<u32> {
    if addr.ip().is_loopback() {
        return None;
    }
    if addr.is_ipv6() {
        let idx = ACTIVE_TUN_PHYS_IF6.load(Ordering::Acquire);
        if idx != 0 {
            return Some(idx);
        }
    }
    match ACTIVE_TUN_PHYS_IF4.load(Ordering::Acquire) {
        0 => None,
        idx => Some(idx),
    }
}

/// 若当前存在活动 TUN，则将出站 UDP 套接字钉在物理网卡上，避免 QUIC 测速或重拨撞进低 MTU 的 TUN。
pub(crate) fn pin_udp_socket_to_active_physical_if(
    sock: &std::net::UdpSocket,
    destination: SocketAddr,
) {
    let Some(idx) = active_tun_physical_interface(destination) else {
        return;
    };
    let result = if destination.is_ipv4() {
        pin_v4(sock, idx)
    } else {
        pin_v6(sock, idx)
    };
    if let Err(error) = result {
        tracing::debug!(%destination, idx, %error, "绑定出站 UDP 到物理出口网卡失败");
    }
}

async fn connect_tcp_raw_with_interface(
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
    if addr.is_ipv6()
        && !addr.ip().is_loopback()
        && let Some(idx) = interface
    {
        pin_v6(&sock, idx)?;
    }
    sock.connect(addr).await
}

/// 连接上游节点 TCP（用于 AnyTLS 建连与测速）：TUN 开启期间自动绕过虚拟网卡走物理出口。
pub(crate) async fn connect_tcp_bypassing_tun(addr: SocketAddr) -> io::Result<TcpStream> {
    connect_tcp_raw_with_interface(addr, active_tun_physical_interface(addr)).await
}

async fn connect_tcp_with_interface(
    addr: SocketAddr,
    interface: Option<u32>,
) -> io::Result<TcpStream> {
    let stream = connect_tcp_raw_with_interface(addr, interface).await?;
    configure_direct_tcp(&stream);
    Ok(stream)
}

#[derive(Debug, Default)]
pub struct DirectDialer {
    /// 直连套接字要绑到的物理 IPv4 接口索引；0 表示不绑（TUN 关着）。
    if4: AtomicU32,
    /// 直连套接字要绑到的物理 IPv6 接口索引；0 表示不绑。
    if6: AtomicU32,
}

impl DirectDialer {
    pub fn set_interface(&self, if_index: Option<u32>) {
        self.if4.store(if_index.unwrap_or(0), Ordering::Relaxed);
    }

    pub(crate) fn set_ipv6_interface(&self, if_index: Option<u32>) {
        tracing::debug!(?if_index, "直连：设置 IPv6 出口网卡");
        self.if6.store(if_index.unwrap_or(0), Ordering::Relaxed);
    }

    fn interface_for(&self, address: SocketAddr) -> Option<u32> {
        if address.is_ipv6() {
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

    /// 连一个地址；TUN 开着时绑到物理网卡。
    pub async fn connect_tcp(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        connect_tcp_with_interface(addr, self.interface_for(addr)).await
    }

    /// 在 `total` 内解析（操作系统解析器）并连接，用 RFC 8305 Happy Eyeballs 做地址竞速，
    /// 这样坏掉的 IPv6 路径大约 200 毫秒就落到 IPv4，而不是一直卡住。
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
        let ipv6 = std::num::NonZeroU32::new(self.if6.load(Ordering::Relaxed))
            .map(std::num::NonZeroU32::get)
            .or(ipv4);
        connect_happy_eyeballs_with(addrs, remaining, HAPPY_EYEBALLS_DELAY, move |addr| {
            connect_tcp_with_interface(addr, if addr.is_ipv4() { ipv4 } else { ipv6 })
        })
        .await
    }

    /// 直连流量用的、未连接的 IPv4 UDP 套接字，绑定方式和 `connect_tcp` 一样。
    /// Windows 上设 `SIO_UDP_CONNRESET = FALSE`，这样 ICMP 端口不可达不会污染它。
    pub fn bind_udp_v4(&self) -> io::Result<UdpSocket> {
        let std_sock = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))?;
        protocol::udp::disable_udp_connreset(&std_sock)?;
        std_sock.set_nonblocking(true)?;
        if let Some(idx) = self.interface() {
            pin_v4(&std_sock, idx)?;
        }
        UdpSocket::from_std(std_sock)
    }

    pub(crate) fn bind_udp_for(&self, destination: SocketAddr) -> io::Result<UdpSocket> {
        use std::net::Ipv6Addr;
        if destination.is_ipv4() {
            return self.bind_udp_v4();
        }
        let socket = std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))?;
        protocol::udp::disable_udp_connreset(&socket)?;
        socket.set_nonblocking(true)?;
        if !destination.ip().is_loopback()
            && let Some(index) = self.interface_for(destination)
        {
            pin_v6(&socket, index)?;
        }
        UdpSocket::from_std(socket)
    }
}

#[cfg(windows)]
fn pin_v4<S: std::os::windows::io::AsRawSocket>(sock: &S, if_index: u32) -> io::Result<()> {
    win::set_unicast_if_v4(sock.as_raw_socket(), if_index)
}

#[cfg(windows)]
fn pin_v6<S: std::os::windows::io::AsRawSocket>(sock: &S, if_index: u32) -> io::Result<()> {
    win::set_unicast_if_v6(sock.as_raw_socket(), if_index)
}

#[cfg(target_os = "macos")]
fn pin_v4<S: std::os::fd::AsRawFd>(sock: &S, if_index: u32) -> io::Result<()> {
    macos_pin(sock, false, if_index)
}

#[cfg(target_os = "macos")]
fn pin_v6<S: std::os::fd::AsRawFd>(sock: &S, if_index: u32) -> io::Result<()> {
    macos_pin(sock, true, if_index)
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
        let error = io::Error::last_os_error();
        tracing::debug!(ipv6, index, %error, "macOS 直连：绑定物理网卡失败");
        Err(error)
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
fn pin_v4<S>(_sock: &S, _if_index: u32) -> io::Result<()> {
    Ok(())
}

#[cfg(not(any(windows, target_os = "macos")))]
fn pin_v6<S>(_sock: &S, _if_index: u32) -> io::Result<()> {
    Ok(())
}

/// 操作系统访问公网会用的接口。必须在装上 TUN 半默认路由之前查询
/// （之后它会回答 TUN 自己）。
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

/// 操作系统访问公网 IPv6 会用的物理接口索引；纯 IPv4 环境返回 `None`。
pub fn detect_physical_interface_v6() -> Option<u32> {
    #[cfg(windows)]
    {
        win::best_interface_v6(std::net::Ipv6Addr::new(0x2400, 0x3200, 0, 0, 0, 0, 0, 1))
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(windows)]
mod win {
    use std::io;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const IPPROTO_IP: i32 = 0;
    const IPPROTO_IPV6: i32 = 41;
    const IP_UNICAST_IF: i32 = 31;
    const IPV6_UNICAST_IF: i32 = 31;
    const AF_INET6: u16 = 23;

    #[repr(C)]
    struct SockAddrIn6 {
        sin6_family: u16,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }

    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
        fn WSAGetLastError() -> i32;
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetBestInterface(dw_dest_addr: u32, pdw_best_if_index: *mut u32) -> u32;
        fn GetBestInterfaceEx(p_dest_addr: *const SockAddrIn6, pdw_best_if_index: *mut u32) -> u32;
    }

    pub fn set_unicast_if_v4(sock: u64, if_index: u32) -> io::Result<()> {
        // 对 IPv4，IP_UNICAST_IF 要的接口索引是网络字节序。
        let value = if_index.to_be();
        // SAFETY：调用方拥有的有效套接字句柄；optval 指向 4 个活着的字节。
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
            // SAFETY：普通的线程局部错误查询。
            Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
        }
    }

    pub fn set_unicast_if_v6(sock: u64, if_index: u32) -> io::Result<()> {
        // 对 IPv6，Windows 的 IPV6_UNICAST_IF 要求接口索引为主机字节序。
        let value = if_index;
        // SAFETY：调用方拥有的有效套接字句柄；optval 指向 4 个活着的字节。
        let rc = unsafe {
            setsockopt(
                sock as usize,
                IPPROTO_IPV6,
                IPV6_UNICAST_IF,
                &value as *const u32 as *const u8,
                std::mem::size_of::<u32>() as i32,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            // SAFETY：普通的线程局部错误查询。
            Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
        }
    }

    pub fn best_interface_v4(dest: Ipv4Addr) -> Option<u32> {
        let mut index = 0u32;
        // dwDestAddr 是 IPAddr（内存里是网络字节序）。
        // SAFETY：这次调用期间 `index` 是有效的输出指针。
        let rc = unsafe { GetBestInterface(u32::from_ne_bytes(dest.octets()), &mut index) };
        (rc == 0 && index != 0).then_some(index)
    }

    pub fn best_interface_v6(dest: Ipv6Addr) -> Option<u32> {
        let addr = SockAddrIn6 {
            sin6_family: AF_INET6,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: dest.octets(),
            sin6_scope_id: 0,
        };
        let mut index = 0u32;
        // SAFETY：`addr` 按 Win32 `SOCKADDR_IN6` 布局有效，`index` 为有效输出指针。
        let rc = unsafe { GetBestInterfaceEx(&addr, &mut index) };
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
            // 绑到物理网卡之后，发送和绑定仍然必须可行。
            dialer.set_interface(Some(idx));
        }
        let udp = dialer.bind_udp_v4().unwrap();
        assert!(udp.local_addr().unwrap().is_ipv4());

        // 不绑定地拨到回环监听器（绑到物理网卡会合理地到不了回环，所以这条路径不绑定来测）。
        dialer.set_interface(None);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let s = dialer
            .connect_target(&TargetAddr::Ip(addr), Duration::from_secs(2))
            .await
            .unwrap();
        assert!(s.nodelay().unwrap());
    }

    #[test]
    fn active_tun_physical_interface_skips_loopback_and_clears_cleanly() {
        set_active_tun_physical_interfaces(Some(28), Some(29));
        assert_eq!(
            active_tun_physical_interface("1.1.1.1:443".parse().unwrap()),
            Some(28)
        );
        assert_eq!(
            active_tun_physical_interface("[2606:4700:4700::1111]:443".parse().unwrap()),
            Some(29)
        );
        assert_eq!(
            active_tun_physical_interface("127.0.0.1:443".parse().unwrap()),
            None
        );
        assert_eq!(
            active_tun_physical_interface("[::1]:443".parse().unwrap()),
            None
        );
        clear_active_tun_physical_interfaces();
        assert_eq!(
            active_tun_physical_interface("1.1.1.1:443".parse().unwrap()),
            None
        );
        assert_eq!(
            active_tun_physical_interface("[2606:4700:4700::1111]:443".parse().unwrap()),
            None
        );
    }
}
