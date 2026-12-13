//! 主动的网络变化检测。
//! Wi-Fi 或以太网切换、DHCP 重新分配地址、从休眠唤醒，都会悄悄把现有隧道黑洞掉
//! （TCP AnyTLS 会话死掉，TUN 的 `/32` 服务端路由指向过期网关，QUIC 则等到空闲超时）。
//! 与其等那个超时，不如用便宜的 1 秒轮询盯着「操作系统访问这个节点会用的源地址」，
//! 再加墙钟和单调时钟的间隙，发现变化就立刻拆掉会话，让调用方马上重连。
//! 探测是一只已连接但不用来发数据的 UDP 套接字（`connect()` 只做路由查找，不发包）。
//! TUN 开着时节点 IP 被 `/32` 路由绑到物理网关，所以答案仍然反映物理网卡，而不是 TUN 适配器。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant, SystemTime};

/// 监视器采样路由指纹的间隔。
pub const POLL_INTERVAL: Duration = Duration::from_secs(1);
/// 两次采样的间隔比 `POLL_INTERVAL` 长这么多，说明机器休眠了（或进程被冻住）：
/// 这时每条隧道套接字都已经过期。
const RESUME_GAP: Duration = Duration::from_secs(15);
/// 变化后的指纹必须连续观察到这么多次（给 DHCP 抖动防抖）。
const CONFIRM_SAMPLES: u32 = 2;

/// 操作系统当前选来访问 `dest` 的源 IP；没有路由时为 `None`
/// （例如切换网卡中途网卡是掉的）。
pub fn route_fingerprint(dest: SocketAddr) -> Option<IpAddr> {
    let bind: SocketAddr = if dest.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let sock = std::net::UdpSocket::bind(bind).ok()?;
    sock.connect(dest).ok()?;
    let ip = sock.local_addr().ok()?.ip();
    (!ip.is_unspecified()).then_some(ip)
}

/// 默认 IPv4 路由的指纹（没有会话在跑时使用）。
pub fn default_route_fingerprint() -> Option<IpAddr> {
    route_fingerprint(SocketAddr::from((Ipv4Addr::new(223, 5, 5, 5), 53)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetChange {
    /// 通往节点的本地源地址变了（或路由消失了）。
    AddressChanged {
        from: Option<IpAddr>,
        to: Option<IpAddr>,
    },
    /// 两次采样间隔很长：机器睡过，或进程被冻住过。
    Resumed { gap: Duration },
}

impl NetChange {
    pub fn describe(&self) -> String {
        let show =
            |ip: &Option<IpAddr>| ip.map_or_else(|| "无可用路由".to_string(), |v| v.to_string());
        match self {
            Self::AddressChanged { from, to } => {
                format!("检测到网络切换（本机出口 {} → {}）", show(from), show(to))
            }
            Self::Resumed { gap } => {
                format!("检测到系统休眠唤醒（停顿约 {} 秒）", gap.as_secs())
            }
        }
    }
}

/// 监视器背后的纯状态机（不碰网络也能单测）。
#[derive(Debug)]
pub struct NetChangeDetector {
    baseline: Option<IpAddr>,
    candidate: Option<Option<IpAddr>>,
    confirm: u32,
    last_wall: SystemTime,
    last_mono: Instant,
}

impl NetChangeDetector {
    pub fn new(baseline: Option<IpAddr>, wall: SystemTime, mono: Instant) -> Self {
        Self {
            baseline,
            candidate: None,
            confirm: 0,
            last_wall: wall,
            last_mono: mono,
        }
    }

    pub fn baseline(&self) -> Option<IpAddr> {
        self.baseline
    }

    /// 喂入一次采样。变化被确认后返回这次变化；然后检测器把新指纹当成基线。
    pub fn observe(
        &mut self,
        fp: Option<IpAddr>,
        wall: SystemTime,
        mono: Instant,
    ) -> Option<NetChange> {
        let wall_gap = wall.duration_since(self.last_wall).unwrap_or_default();
        let mono_gap = mono.saturating_duration_since(self.last_mono);
        self.last_wall = wall;
        self.last_mono = mono;
        let gap = wall_gap.max(mono_gap);
        if gap >= POLL_INTERVAL + RESUME_GAP {
            self.baseline = fp;
            self.candidate = None;
            self.confirm = 0;
            return Some(NetChange::Resumed { gap });
        }

        if fp == self.baseline {
            self.candidate = None;
            self.confirm = 0;
            return None;
        }
        if self.candidate == Some(fp) {
            self.confirm += 1;
        } else {
            self.candidate = Some(fp);
            self.confirm = 1;
        }
        if self.confirm >= CONFIRM_SAMPLES {
            let from = self.baseline;
            self.baseline = fp;
            self.candidate = None;
            self.confirm = 0;
            return Some(NetChange::AddressChanged { from, to: fp });
        }
        None
    }
}

/// 一直轮询，直到通往 `dest` 的路由变化，或机器从休眠恢复。
pub(crate) async fn wait_for_change(dest: SocketAddr, baseline: Option<IpAddr>) -> NetChange {
    let mut det = NetChangeDetector::new(baseline, SystemTime::now(), Instant::now());
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await;
    loop {
        tick.tick().await;
        let fp = route_fingerprint(dest);
        if let Some(change) = det.observe(fp, SystemTime::now(), Instant::now()) {
            return change;
        }
    }
}

/// CLI 退避时只有确认路由恢复或唤醒才提前重试，断网本身不触发拨号。
pub async fn wait_for_usable_route_change() {
    let mut detector = NetChangeDetector::new(
        default_route_fingerprint(),
        SystemTime::now(),
        Instant::now(),
    );
    loop {
        tokio::time::sleep(POLL_INTERVAL).await;
        let fp = default_route_fingerprint();
        if detector
            .observe(fp, SystemTime::now(), Instant::now())
            .is_some()
            && fp.is_some()
        {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    #[tokio::test]
    async fn route_changed_before_watcher_started() {
        let change = tokio::time::timeout(
            Duration::from_secs(5),
            wait_for_change("127.0.0.1:9".parse().unwrap(), ip("192.0.2.1")),
        )
        .await
        .unwrap();
        assert_eq!(
            change,
            NetChange::AddressChanged {
                from: ip("192.0.2.1"),
                to: ip("127.0.0.1")
            }
        );
    }

    #[test]
    fn address_change_requires_confirmation_and_rebaselines() {
        let w0 = SystemTime::now();
        let m0 = Instant::now();
        let at = |i: u64| (w0 + POLL_INTERVAL * i as u32, m0 + POLL_INTERVAL * i as u32);
        let mut d = NetChangeDetector::new(ip("192.168.1.5"), w0, m0);

        let (w, m) = at(1);
        assert_eq!(d.observe(ip("192.168.1.5"), w, m), None);
        // Wi-Fi 掉了：一次采样没有路由，然后新地址出现两次。
        let (w, m) = at(2);
        assert_eq!(d.observe(None, w, m), None);
        let (w, m) = at(3);
        assert_eq!(d.observe(ip("10.1.0.20"), w, m), None);
        let (w, m) = at(4);
        assert_eq!(
            d.observe(ip("10.1.0.20"), w, m),
            Some(NetChange::AddressChanged {
                from: ip("192.168.1.5"),
                to: ip("10.1.0.20"),
            })
        );
        assert_eq!(d.baseline(), ip("10.1.0.20"));
        let (w, m) = at(5);
        assert_eq!(d.observe(ip("10.1.0.20"), w, m), None);
    }

    #[test]
    fn single_flap_is_ignored() {
        let w0 = SystemTime::now();
        let m0 = Instant::now();
        let mut d = NetChangeDetector::new(ip("192.168.1.5"), w0, m0);
        assert_eq!(
            d.observe(None, w0 + POLL_INTERVAL, m0 + POLL_INTERVAL),
            None
        );
        assert_eq!(
            d.observe(
                ip("192.168.1.5"),
                w0 + POLL_INTERVAL * 2,
                m0 + POLL_INTERVAL * 2
            ),
            None
        );
        assert_eq!(
            d.observe(None, w0 + POLL_INTERVAL * 3, m0 + POLL_INTERVAL * 3),
            None
        );
    }

    #[test]
    fn long_gap_is_reported_as_resume() {
        let w0 = SystemTime::now();
        let m0 = Instant::now();
        let mut d = NetChangeDetector::new(ip("192.168.1.5"), w0, m0);
        // 休眠期间单调时钟停了，墙钟跳了 10 分钟。
        let got = d.observe(
            ip("192.168.1.5"),
            w0 + Duration::from_secs(600),
            m0 + POLL_INTERVAL,
        );
        assert!(matches!(got, Some(NetChange::Resumed { gap }) if gap >= Duration::from_secs(600)));
    }

    #[test]
    fn loopback_route_fingerprint_works() {
        assert_eq!(
            route_fingerprint("127.0.0.1:9".parse().unwrap()),
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
    }
}
