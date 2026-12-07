pub mod anytls;
pub mod auth;
pub mod brutal;
pub mod dedup;
pub mod domain;
pub mod frame;
pub mod happy_eyeballs;
pub mod hy2;
pub mod io;
pub mod pacer;
pub mod share;
pub mod sniff;
pub mod udp;

pub const ALPN_PROTOCOL: &[u8] = b"h3";
pub const DEFAULT_INITIAL_MTU: u16 = 1200;

/// 任一活动隧道走 QUIC / Hysteria2 时的 TUN MTU。故意低于 `DEFAULT_INITIAL_MTU`
/// 对应的 QUIC 数据报上限（约 1160 字节，再减去 12–24 字节的 `UdpFrame` 头），
/// 这样从 TUN 读出的整包 UDP 不会超过 `max_datagram_size`，在路径 MTU 探测之前就被丢掉。
pub const TUN_MTU: u16 = 1120;

/// 所有活动隧道都是 TCP（AnyTLS）时的 TUN MTU。没有 1200 字节的 QUIC 数据报上限，
/// 在 1500 字节以太网之下留 100 字节，给 PPPoE 和额外封装。
pub const TUN_MTU_TCP: u16 = 1400;

/// QUIC 保活间隔。要够密，才能保住 NAT 映射，并给丢包检测喂样本，尽快发现死路径。
/// 一个 `MAX_IDLE_TIMEOUT` 窗口里至少能放下 3 次保活（含它们的 PTO 重传），
/// 这样一条丢包但还活着的路径不会被当成黑洞。
pub const KEEP_ALIVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(3);

/// QUIC 空闲超时：一条已经黑洞的路径多久会被判死并触发重连。
/// 以前是 60 秒，后来 15 秒；现在 10 秒，是为了缩短游戏卡住的时间。
/// 切网和休眠唤醒由客户端的网络监视提前发现，不必干等这个超时。
pub const MAX_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// 发出的 QUIC 数据报队列。故意做小：拥塞时过期的游戏包没有价值。
/// 队列满了以后 quinn 会丢掉最旧的数据报，用来限制排队延迟，而不是堆出好几秒的积压。
pub const DATAGRAM_SEND_BUFFER: usize = 128 * 1024;

/// 收到的 QUIC 数据报队列（应用层读取一侧）。
pub const DATAGRAM_RECV_BUFFER: usize = 1024 * 1024;

/// 当前 Unix 时间戳（秒）。时钟不可用时返回 0。
pub fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
