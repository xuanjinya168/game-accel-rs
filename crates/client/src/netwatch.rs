//! Proactive network-change detection.
//!
//! A Wi-Fi / Ethernet switch, DHCP re-addressing, or wake-from-sleep silently black-holes the
//! existing tunnel (TCP AnyTLS sessions die, TUN's `/32` server route points at a stale
//! gateway, QUIC waits for its idle timeout). Instead of waiting for that timeout, a cheap
//! 2s poll watches the *source address the OS would use to reach the node* plus wall/mono
//! clock gaps, and tears the session down immediately so the caller reconnects right away.
//!
//! The probe is a connected-but-unused UDP socket (`connect()` only performs a route lookup;
//! no packet is sent). With TUN active the node IP is pinned to the physical gateway by a
//! `/32` route, so the answer still reflects the physical NIC rather than the TUN adapter.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant, SystemTime};

/// How often the watcher samples the route fingerprint.
pub const POLL_INTERVAL: Duration = Duration::from_secs(2);
/// A gap this much longer than `POLL_INTERVAL` between two samples means the machine was
/// suspended (or the process frozen): every tunnel socket is stale by now.
const RESUME_GAP: Duration = Duration::from_secs(15);
/// A changed fingerprint must be observed this many consecutive times (debounce DHCP flaps).
const CONFIRM_SAMPLES: u32 = 2;

/// Source IP the OS currently picks to reach `dest`, or `None` when there is no route
/// (e.g. the NIC is down mid-switch).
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

/// Fingerprint of the default IPv4 route (used while no session is running).
pub fn default_route_fingerprint() -> Option<IpAddr> {
    route_fingerprint(SocketAddr::from((Ipv4Addr::new(223, 5, 5, 5), 53)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetChange {
    /// The local source address towards the node changed (or the route vanished).
    AddressChanged {
        from: Option<IpAddr>,
        to: Option<IpAddr>,
    },
    /// Long gap between samples: the machine was asleep / the process was frozen.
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

/// Pure state machine behind the watcher (unit-testable without touching the network).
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

    /// Feed one sample. Returns a change once it is confirmed; the detector then adopts the
    /// new fingerprint as its baseline.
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

/// Poll until the route towards `dest` changes or the machine resumes from sleep.
pub(crate) async fn wait_for_change(dest: SocketAddr) -> NetChange {
    let mut det =
        NetChangeDetector::new(route_fingerprint(dest), SystemTime::now(), Instant::now());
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

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    #[test]
    fn address_change_requires_confirmation_and_rebaselines() {
        let w0 = SystemTime::now();
        let m0 = Instant::now();
        let at = |i: u64| (w0 + POLL_INTERVAL * i as u32, m0 + POLL_INTERVAL * i as u32);
        let mut d = NetChangeDetector::new(ip("192.168.1.5"), w0, m0);

        let (w, m) = at(1);
        assert_eq!(d.observe(ip("192.168.1.5"), w, m), None);
        // Wi-Fi drops: no route for one sample, then a new address twice.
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
        // Monotonic clock paused during sleep, wall clock jumped 10 minutes.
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
