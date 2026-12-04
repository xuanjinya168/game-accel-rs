use anyhow::{Context, Result};
use protocol::{
    ALPN_PROTOCOL, DATAGRAM_RECV_BUFFER, DATAGRAM_SEND_BUFFER, DEFAULT_INITIAL_MTU,
    KEEP_ALIVE_INTERVAL, MAX_IDLE_TIMEOUT,
};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, TransportConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// Fast synchronous syntax validation for `host:port` / `ip:port` / `[ipv6]:port`,
/// delegating to the domain `ServerEndpoint` value object ("parse, don't validate").
pub fn validate_server_addr(raw: &str) -> Result<()> {
    protocol::domain::ServerEndpoint::parse(raw).map(|_| ())
}

/// Resolve server `IP:port` or `domain:port` to its single preferred address (first entry of
/// [`resolve_server_addrs`]: IPv4 first so TUN route pinning works, IPv6 as fallback).
pub async fn resolve_server_addr(raw: &str) -> Result<SocketAddr> {
    resolve_server_addrs(raw)
        .await?
        .into_iter()
        .next()
        .with_context(|| format!("节点域名无可用 IP: {}", raw.trim()))
}

/// Resolve server `IP:port` or `domain:port` to a de-duplicated candidate list ordered
/// IPv4 first (in resolver order) then IPv6, so multi-A-record / dual-stack nodes can fail
/// over to the next address when the first one is unreachable.
pub async fn resolve_server_addrs(raw: &str) -> Result<Vec<SocketAddr>> {
    let s = raw.trim();
    if let Ok(addr) = s.parse::<SocketAddr>() {
        return Ok(vec![addr]);
    }
    validate_server_addr(s)?;
    let resolved: Vec<SocketAddr> =
        tokio::time::timeout(Duration::from_secs(4), tokio::net::lookup_host(s))
            .await
            .with_context(|| format!("解析节点域名超时: {s}"))?
            .with_context(|| format!("解析节点域名失败: {s}"))?
            .collect();
    let ordered = order_candidates(resolved);
    if ordered.is_empty() {
        anyhow::bail!("节点域名无可用 IP: {s}");
    }
    Ok(ordered)
}

/// De-duplicate (canonicalizing v4-mapped IPv6) and order IPv4 before IPv6, keeping the
/// resolver's relative order inside each family.
pub(crate) fn order_candidates(resolved: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut v4: Vec<SocketAddr> = Vec::new();
    let mut v6: Vec<SocketAddr> = Vec::new();
    for addr in resolved {
        let addr = SocketAddr::new(addr.ip().to_canonical(), addr.port());
        let bucket = if addr.is_ipv4() { &mut v4 } else { &mut v6 };
        if !bucket.contains(&addr) {
            bucket.push(addr);
        }
    }
    v4.extend(v6);
    v4
}

/// Ordered connection attempts over the resolved candidates. IPv4 stays first, but address
/// families are interleaved (RFC 8305: v4, v6, v4, ...) so a dual-stack node with several dead
/// A records still gets its AAAA tried within the attempt budget instead of retrying the same
/// IPv4s forever. A single-address node still gets `min_attempts` tries.
pub(crate) fn attempt_plan(
    candidates: &[SocketAddr],
    min_attempts: usize,
    max_attempts: usize,
) -> Vec<SocketAddr> {
    if candidates.is_empty() {
        return Vec::new();
    }
    let ordered = protocol::happy_eyeballs::interleave_by_family(candidates.to_vec());
    let n = ordered
        .len()
        .clamp(min_attempts, max_attempts.max(min_attempts));
    (0..n).map(|i| ordered[i % ordered.len()]).collect()
}

/// Total wall-clock budget for a node latency probe (DNS resolution + candidate racing).
pub(crate) const PROBE_TOTAL_TIMEOUT: Duration = Duration::from_secs(4);
const PROBE_MAX_STAGGER: Duration = Duration::from_millis(800);
/// When post-DNS `remaining` is already this tight (<= 250ms), launch all candidates up front
/// concurrently rather than paying OS timer-tick wakeups (~15.6ms on Windows) between staggers.
const PROBE_CONCURRENT_THRESHOLD: Duration = Duration::from_millis(250);
/// Max candidate addresses tried per connect round AND raced by latency probes (shared so a
/// node reachable only via a later backup IP probes OK whenever it can actually connect).
pub(crate) const MAX_CONNECT_CANDIDATES: usize = 4;

/// Allocate the stagger between successive probe candidates from the post-DNS `remaining`
/// budget so every candidate starts within the first third of `remaining`, reserving at least
/// two thirds for the last candidate's handshake; when `remaining` is already tight
/// (`<= PROBE_CONCURRENT_THRESHOLD`), return `ZERO` to launch all candidates concurrently.
pub(crate) fn probe_stagger(remaining: Duration, candidate_count: usize) -> Duration {
    let n = candidate_count.min(MAX_CONNECT_CANDIDATES);
    let gaps = n.saturating_sub(1) as u32;
    if gaps == 0 || remaining <= PROBE_CONCURRENT_THRESHOLD {
        return Duration::ZERO;
    }
    (remaining / (3 * gaps)).min(PROBE_MAX_STAGGER)
}

/// Race up to [`MAX_CONNECT_CANDIDATES`] addresses within the post-DNS `remaining` budget,
/// spacing attempts with [`probe_stagger`] so even the 4th candidate gets a real handshake
/// window when earlier candidates hang without replying.
pub(crate) async fn race_candidates_within<T, F, Fut>(
    candidates: &[SocketAddr],
    remaining: Duration,
    attempt: F,
) -> Result<T>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    if remaining.is_zero() {
        anyhow::bail!("测速超时 (>4s)");
    }
    let stagger = probe_stagger(remaining, candidates.len());
    tokio::time::timeout(remaining, race_candidates(candidates, stagger, attempt))
        .await
        .context("测速超时 (>4s)")?
}

/// Happy-Eyeballs style race for latency probes: start the first candidate, start the next one
/// after `stagger` (or immediately when an attempt fails), return the first success. A
/// non-retryable error (e.g. auth rejected) ends the race at once. The caller bounds the total
/// time with its own timeout.
pub(crate) async fn race_candidates<T, F, Fut>(
    candidates: &[SocketAddr],
    stagger: Duration,
    attempt: F,
) -> Result<T>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    use futures_util::stream::{FuturesUnordered, StreamExt};

    let mut ordered = protocol::happy_eyeballs::interleave_by_family(candidates.to_vec());
    ordered.truncate(MAX_CONNECT_CANDIDATES);
    if ordered.is_empty() {
        anyhow::bail!("节点无可用地址");
    }
    let mut pending = ordered.into_iter();
    let mut running = FuturesUnordered::new();
    let origin = tokio::time::Instant::now();
    let mut launched: u32 = 0;
    if stagger.is_zero() {
        // Tight remaining budget: start all candidates concurrently without timer wakeups.
        for addr in pending.by_ref() {
            running.push(attempt(addr));
            launched += 1;
        }
    } else if let Some(addr) = pending.next() {
        running.push(attempt(addr));
        launched = 1;
    }

    // Schedule each subsequent candidate against the shared `origin` (`origin + stagger * launched`)
    // so wakeup delays never accumulate across candidates.
    let mut last_err: Option<anyhow::Error> = None;
    loop {
        let next_deadline = origin + stagger * launched;
        tokio::select! {
            res = running.next() => match res {
                Some(Ok(v)) => return Ok(v),
                Some(Err(e)) => {
                    if !crate::classify(&e).is_retryable() {
                        return Err(e);
                    }
                    last_err = Some(e);
                    if let Some(addr) = pending.next() {
                        running.push(attempt(addr));
                        launched += 1;
                    } else if running.is_empty() {
                        break;
                    }
                }
                None => break,
            },
            _ = tokio::time::sleep_until(next_deadline), if pending.len() > 0 => {
                if let Some(addr) = pending.next() {
                    running.push(attempt(addr));
                    launched += 1;
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("所有节点地址均不可达")))
}

/// Local wildcard bind address matching the server's address family
/// (an IPv4-only socket cannot reach an IPv6 node and vice versa).
pub(crate) fn unspecified_bind_for(server: SocketAddr) -> SocketAddr {
    if server.is_ipv6() {
        SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0))
    }
}

pub(crate) fn bind_tuned_udp_socket(
    addr: SocketAddr,
    buf_bytes: usize,
) -> Result<std::net::UdpSocket> {
    let domain = if addr.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))
        .context("create UDP socket")?;
    // Raise OS UDP socket buffers (Windows defaults to ~64 KB which overflows under high-BDP QUIC)
    // and read them back so a kernel clamp is visible in the log instead of masquerading as
    // public-path packet loss.
    protocol::udp::tune_socket_buffers(&sock, buf_bytes, "client QUIC", false);
    sock.bind(&addr.into()).context("bind UDP socket")?;
    Ok(sock.into())
}

pub(crate) fn build_rustls_client_config(
    insecure: bool,
    alpn: Option<&[u8]>,
) -> rustls::ClientConfig {
    let mut tls_config = if insecure {
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    if let Some(proto) = alpn {
        tls_config.alpn_protocols = vec![proto.to_vec()];
    }
    tls_config
}

pub(crate) fn build_client_config(
    insecure: bool,
    is_udp_lane: bool,
    brutal_mbps: u32,
) -> Result<ClientConfig> {
    let tls_config = build_rustls_client_config(insecure, Some(ALPN_PROTOCOL));

    let quic_crypto = QuicClientConfig::try_from(tls_config)?;
    let mut client_config = ClientConfig::new(Arc::new(quic_crypto));

    let mut transport = TransportConfig::default();
    transport.initial_mtu(DEFAULT_INITIAL_MTU);
    transport.mtu_discovery_config(Some(quinn::MtuDiscoveryConfig::default()));
    if is_udp_lane {
        // Dedicated game UDP datagram lane: minimal stream overhead, bounded 128 KB send buffer
        transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(4));
        transport.datagram_receive_buffer_size(Some(DATAGRAM_RECV_BUFFER));
        transport.datagram_send_buffer_size(DATAGRAM_SEND_BUFFER);
    } else {
        // Dedicated bulk TCP stream lane: large BDP windows, high stream concurrency
        transport.stream_receive_window(quinn::VarInt::from_u32(16 * 1024 * 1024));
        transport.receive_window(quinn::VarInt::from_u32(64 * 1024 * 1024));
        transport.send_window(32 * 1024 * 1024);
        transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(1024));
        transport.datagram_receive_buffer_size(None);
    }
    transport.keep_alive_interval(Some(KEEP_ALIVE_INTERVAL));
    transport.max_idle_timeout(Some(MAX_IDLE_TIMEOUT.try_into()?));
    // Brutal is strictly restricted to the bulk TCP lane; the game UDP lane always uses BBR.
    if !is_udp_lane && brutal_mbps > 0 {
        transport.congestion_controller_factory(Arc::new(protocol::brutal::BrutalConfig::new(
            brutal_mbps,
        )));
    } else {
        transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    }

    client_config.transport_config(Arc::new(transport));
    Ok(client_config)
}

#[derive(Debug)]
struct SkipServerVerification;

impl ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn candidates_are_deduped_ipv4_first() {
        let got = order_candidates(vec![
            sa("[2001:db8::1]:443"),
            sa("1.1.1.1:443"),
            sa("[::ffff:1.1.1.1]:443"),
            sa("2.2.2.2:443"),
            sa("1.1.1.1:443"),
            sa("[2001:db8::2]:443"),
        ]);
        assert_eq!(
            got,
            vec![
                sa("1.1.1.1:443"),
                sa("2.2.2.2:443"),
                sa("[2001:db8::1]:443"),
                sa("[2001:db8::2]:443"),
            ]
        );
    }

    #[test]
    fn attempt_plan_fails_over_across_candidates() {
        let one = [sa("1.1.1.1:443")];
        assert_eq!(attempt_plan(&one, 2, 4), vec![one[0], one[0]]);

        let multi = [
            sa("1.1.1.1:443"),
            sa("2.2.2.2:443"),
            sa("[2001:db8::1]:443"),
        ];
        assert_eq!(
            attempt_plan(&multi, 2, 4),
            vec![multi[0], multi[2], multi[1]],
            "IPv4 first, then the other family"
        );

        // 4 dead A records + 1 AAAA: the AAAA must still get a slot within the budget.
        let mut dual: Vec<SocketAddr> = (1..=4).map(|i| sa(&format!("10.0.0.{i}:443"))).collect();
        dual.push(sa("[2001:db8::9]:443"));
        let plan = attempt_plan(&dual, 2, 4);
        assert_eq!(plan.len(), 4);
        assert_eq!(plan[0], dual[0], "IPv4 stays preferred");
        assert_eq!(plan[1], dual[4], "IPv6 tried on the 2nd attempt");

        let many: Vec<SocketAddr> = (1..=6).map(|i| sa(&format!("10.0.0.{i}:443"))).collect();
        assert_eq!(attempt_plan(&many, 2, 4), many[..4].to_vec());
        assert!(attempt_plan(&[], 2, 4).is_empty());
    }

    #[tokio::test]
    async fn probe_race_falls_back_to_reachable_candidate() {
        let dead = sa("10.0.0.1:443");
        let alive = sa("10.0.0.2:443");
        let started = std::time::Instant::now();
        let got = race_candidates(&[dead, alive], Duration::from_millis(100), |a| async move {
            if a == dead {
                // Black-holed: never answers.
                std::future::pending::<Result<SocketAddr>>().await
            } else {
                Ok(a)
            }
        })
        .await
        .unwrap();
        assert_eq!(got, alive);
        assert!(started.elapsed() < Duration::from_secs(1));

        // A fast failure advances immediately without waiting for the stagger.
        let got = race_candidates(&[dead, alive], Duration::from_secs(30), |a| async move {
            if a == dead {
                anyhow::bail!("connection refused")
            }
            Ok(a)
        })
        .await
        .unwrap();
        assert_eq!(got, alive);

        // Auth rejection is final.
        let err = race_candidates(&[dead, alive], Duration::from_millis(10), |_a| async move {
            Err::<(), _>(anyhow::Error::from(crate::ConnectError::AuthRejected {
                detail: "bad token".into(),
            }))
        })
        .await
        .unwrap_err();
        assert!(!crate::classify(&err).is_retryable());
    }

    /// Only the 4th candidate is reachable: the real connect plan reaches it, so the probe
    /// must too (shared `MAX_CONNECT_CANDIDATES`), as long as earlier ones fail fast.
    #[tokio::test]
    async fn probe_reaches_same_candidates_as_connect_plan() {
        let cands: Vec<SocketAddr> = (1..=4).map(|i| sa(&format!("10.0.0.{i}:443"))).collect();
        let alive = cands[3];
        assert!(attempt_plan(&cands, 2, MAX_CONNECT_CANDIDATES).contains(&alive));
        let got = race_candidates(&cands, Duration::from_secs(30), |a| async move {
            if a == alive {
                Ok(a)
            } else {
                anyhow::bail!("connection refused")
            }
        })
        .await
        .unwrap();
        assert_eq!(got, alive);
    }

    /// Regression: DNS already consumed part of the 4s probe budget AND the first 3 candidates
    /// hang silently (no fast RST / ICMP) — only the 4th candidate responds. Adaptive stagger
    /// from the remaining budget must still launch the 4th candidate with enough time to finish.
    #[tokio::test]
    async fn probe_reaches_fourth_candidate_when_first_three_hang_after_slow_dns() {
        let cands: Vec<SocketAddr> = (1..=4).map(|i| sa(&format!("10.0.0.{i}:443"))).collect();
        let alive = cands[3];
        // Simulate 3.2s of DNS out of 4.0s -> only 800ms remaining for all 4 candidates!
        // (Previously 3 * 1200ms = 3600ms meant candidate #4 never even started.)
        let remaining = Duration::from_millis(800);
        let stagger = probe_stagger(remaining, cands.len());
        assert!(
            stagger * 3 <= remaining / 2,
            "stagger {stagger:?} leaves <50% of {remaining:?} for the 4th candidate"
        );

        let got = race_candidates_within(&cands, remaining, |a| async move {
            if a == alive {
                // Realistic handshake latency on the 4th candidate.
                tokio::time::sleep(Duration::from_millis(60)).await;
                Ok(a)
            } else {
                // First 3 candidates black-hole forever without failing fast.
                std::future::pending::<Result<SocketAddr>>().await
            }
        })
        .await
        .expect("4th candidate must start and succeed within remaining budget");
        assert_eq!(got, alive);
        // Tight 200ms remaining budget (e.g. 3.8s DNS), first 3 hang, 4th needs an 80ms
        // handshake: `probe_stagger` drops to ZERO so all 4 candidates launch concurrently up
        // front without losing budget to Windows ~15.6ms timer ticks.
        let tight = Duration::from_millis(200);
        assert_eq!(probe_stagger(tight, cands.len()), Duration::ZERO);
        let got_tight = race_candidates_within(&cands, tight, |a| async move {
            if a == alive {
                tokio::time::sleep(Duration::from_millis(80)).await;
                Ok(a)
            } else {
                std::future::pending::<Result<SocketAddr>>().await
            }
        })
        .await
        .expect("4th candidate needing 80ms must succeed inside a 200ms remaining budget");
        assert_eq!(got_tight, alive);

        // Staggered absolute-origin schedule (`remaining = 360ms > PROBE_CONCURRENT_THRESHOLD`):
        // staggers are anchored at `origin + k * 40ms` (not chained relative sleeps), so the
        // 4th candidate launches near ~120ms and still completes an 80ms handshake well within 360ms.
        let mid = Duration::from_millis(360);
        assert!(probe_stagger(mid, cands.len()) > Duration::ZERO);
        let got_mid = race_candidates_within(&cands, mid, |a| async move {
            if a == alive {
                tokio::time::sleep(Duration::from_millis(80)).await;
                Ok(a)
            } else {
                std::future::pending::<Result<SocketAddr>>().await
            }
        })
        .await
        .expect("absolute-origin stagger must finish 4th candidate within 360ms");
        assert_eq!(got_mid, alive);
    }

    #[tokio::test]
    async fn literal_address_resolves_to_single_candidate() {
        assert_eq!(
            resolve_server_addrs("127.0.0.1:8443").await.unwrap(),
            vec![sa("127.0.0.1:8443")]
        );
    }
}
