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

/// 对 `host:port` / `ip:port` / `[ipv6]:port` 做快速的同步语法校验，
/// 交给领域里的 `ServerEndpoint` 值对象（先解析，再使用）。
pub fn validate_server_addr(raw: &str) -> Result<()> {
    protocol::domain::ServerEndpoint::parse(raw).map(|_| ())
}

/// 把服务端的 `IP:port` 或 `domain:port` 解析成它唯一偏好的地址（[`resolve_server_addrs`] 的第一项：
/// 先 IPv4，这样 TUN 路由绑定才行得通；IPv6 作为回退）。
pub async fn resolve_server_addr(raw: &str) -> Result<SocketAddr> {
    resolve_server_addrs(raw)
        .await?
        .into_iter()
        .next()
        .with_context(|| format!("节点域名无可用 IP: {}", raw.trim()))
}

const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(4);
const DNS_TRANSIENT_RETRY_DELAY: Duration = Duration::from_millis(250);

async fn resolve_with_transient_retry<F, Fut>(
    target: &str,
    per_try_timeout: Duration,
    retry_delay: Duration,
    mut lookup: F,
) -> Result<Vec<SocketAddr>>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::io::Result<Vec<SocketAddr>>>,
{
    for attempt in 0..2 {
        match tokio::time::timeout(per_try_timeout, lookup()).await {
            Ok(Ok(resolved)) => {
                let ordered = order_candidates(resolved);
                if ordered.is_empty() {
                    anyhow::bail!("节点域名无可用 IP: {target}");
                }
                return Ok(ordered);
            }
            Ok(Err(err)) if attempt == 0 => {
                // macOS 刚撤销 TUN 临时 DNS 或 Wi-Fi 切换瞬间，mDNSResponder 可能短暂返回瞬时失败，
                // 短等 250ms 重试一次（超时不重试，避免拉长 4 秒阻塞）。
                tracing::debug!(
                    target,
                    %err,
                    delay_ms = retry_delay.as_millis() as u64,
                    "节点域名首次解析失败，短暂重试一次"
                );
                tokio::time::sleep(retry_delay).await;
            }
            Ok(Err(err)) => {
                return Err(err).with_context(|| format!("解析节点域名失败: {target}"));
            }
            Err(_) => {
                anyhow::bail!("解析节点域名超时: {target}");
            }
        }
    }
    unreachable!("dns retry loop always returns on attempt 1")
}

/// 把服务端的 `IP:port` 或 `domain:port` 解析成去重后的候选列表，
/// 先按解析器顺序排 IPv4，再排 IPv6。多条 A 记录或双栈节点在第一个地址不可达时，
/// 可以故障转移到下一个地址。
pub async fn resolve_server_addrs(raw: &str) -> Result<Vec<SocketAddr>> {
    let s = raw.trim();
    if let Ok(addr) = s.parse::<SocketAddr>() {
        return Ok(vec![addr]);
    }
    validate_server_addr(s)?;
    resolve_with_transient_retry(s, DNS_LOOKUP_TIMEOUT, DNS_TRANSIENT_RETRY_DELAY, || async {
        let iter = tokio::net::lookup_host(s).await?;
        Ok(iter.collect())
    })
    .await
}

/// 去重（把 v4 映射的 IPv6 规范化）并把 IPv4 排在 IPv6 前面，
/// 每个地址族内部保留解析器的相对顺序。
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

/// 按解析出的候选排好连接尝试顺序。IPv4 仍然在前，但地址族会交错
///（RFC 8305：v4、v6、v4……），这样有好几条死掉的 A 记录的双栈节点，
/// 仍能在尝试预算内试到 AAAA，而不是永远重试同样的 IPv4。
/// 只有一个地址的节点仍然会试 `min_attempts` 次。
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

/// 节点延迟探测的总墙钟预算（DNS 解析加候选竞速）。
pub(crate) const PROBE_TOTAL_TIMEOUT: Duration = Duration::from_secs(4);
const PROBE_MAX_STAGGER: Duration = Duration::from_millis(800);
/// DNS 之后剩下的时间已经这么紧（不超过 250 毫秒）时，一开始就把所有候选一起发出去，
/// 而不是在错开间隔里付操作系统定时器唤醒的代价（Windows 上大约 15.6 毫秒）。
const PROBE_CONCURRENT_THRESHOLD: Duration = Duration::from_millis(250);
/// 每轮连接最多尝试、延迟探测最多竞速的候选地址数（两边共用，这样只有靠后的备用 IP 能通的节点，
/// 只要真能连上，探测也会成功）。
pub(crate) const MAX_CONNECT_CANDIDATES: usize = 4;

/// 按 DNS 之后剩下的 `remaining` 预算，给相继的探测候选分配错开间隔，
/// 让每个候选都在 `remaining` 的前三分之一内启动，至少留三分之二给最后一个候选握手；
/// `remaining` 已经很紧（`<= PROBE_CONCURRENT_THRESHOLD`）时返回 `ZERO`，所有候选一起发出。
pub(crate) fn probe_stagger(remaining: Duration, candidate_count: usize) -> Duration {
    let n = candidate_count.min(MAX_CONNECT_CANDIDATES);
    let gaps = n.saturating_sub(1) as u32;
    if gaps == 0 || remaining <= PROBE_CONCURRENT_THRESHOLD {
        return Duration::ZERO;
    }
    (remaining / (3 * gaps)).min(PROBE_MAX_STAGGER)
}

/// 在 DNS 之后剩下的 `remaining` 预算内，最多竞速 [`MAX_CONNECT_CANDIDATES`] 个地址，
/// 用 [`probe_stagger`] 错开尝试，这样即使前面的候选一直不回，第 4 个候选也有真正的握手窗口。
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

/// 延迟探测用的 Happy Eyeballs 式竞速：先启动第一个候选，`stagger` 之后启动下一个
///（某次尝试失败则立刻启动），返回第一个成功。不可重试的错误（例如认证被拒绝）立刻结束竞速。
/// 总时间由调用方自己的超时来限制。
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
        // 剩下的预算很紧：所有候选一起启动，不等定时器唤醒。
        for addr in pending.by_ref() {
            running.push(attempt(addr));
            launched += 1;
        }
    } else if let Some(addr) = pending.next() {
        running.push(attempt(addr));
        launched = 1;
    }

    // 后续每个候选都相对共享的 `origin` 来排（`origin + stagger * launched`），
    // 这样唤醒延迟不会在候选之间累加。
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

/// 和服务器地址族匹配的本地通配绑定地址
///（只绑 IPv4 的套接字到不了 IPv6 节点，反过来也一样）。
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
    // 调高操作系统 UDP 套接字缓冲（Windows 默认大约 64 KB，高带宽时延积的 QUIC 会溢出），
    // 并读回来，这样内核裁小了能在日志里看见，而不是伪装成公网路径丢包。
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
        // 专用的游戏 UDP 数据报车道：流开销尽量小，发送缓冲限制在 128 KB
        transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(4));
        transport.datagram_receive_buffer_size(Some(DATAGRAM_RECV_BUFFER));
        transport.datagram_send_buffer_size(DATAGRAM_SEND_BUFFER);
    } else {
        // 专用的批量 TCP 流车道：大带宽时延积窗口，高流并发
        transport.stream_receive_window(quinn::VarInt::from_u32(16 * 1024 * 1024));
        transport.receive_window(quinn::VarInt::from_u32(64 * 1024 * 1024));
        transport.send_window(32 * 1024 * 1024);
        transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(1024));
        transport.datagram_receive_buffer_size(None);
    }
    transport.keep_alive_interval(Some(KEEP_ALIVE_INTERVAL));
    transport.max_idle_timeout(Some(MAX_IDLE_TIMEOUT.try_into()?));
    // Brutal 严格只用于批量 TCP 车道；游戏 UDP 车道始终用 BBR。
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

        // 4 条死掉的 A 记录加 1 条 AAAA：AAAA 仍必须在预算内分到一个名额。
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
                // 被黑洞：永远不回答。
                std::future::pending::<Result<SocketAddr>>().await
            } else {
                Ok(a)
            }
        })
        .await
        .unwrap();
        assert_eq!(got, alive);
        assert!(started.elapsed() < Duration::from_secs(1));

        // 快速失败会立刻推进，不等错开间隔。
        let got = race_candidates(&[dead, alive], Duration::from_secs(30), |a| async move {
            if a == dead {
                anyhow::bail!("connection refused")
            }
            Ok(a)
        })
        .await
        .unwrap();
        assert_eq!(got, alive);

        // 认证拒绝是最终结果。
        let err = race_candidates(&[dead, alive], Duration::from_millis(10), |_a| async move {
            Err::<(), _>(anyhow::Error::from(crate::ConnectError::AuthRejected {
                detail: "bad token".into(),
            }))
        })
        .await
        .unwrap_err();
        assert!(!crate::classify(&err).is_retryable());
    }

    /// 只有第 4 个候选可达：真正的连接计划能到它，探测也必须能到
    /// （共用 `MAX_CONNECT_CANDIDATES`），只要前面的失败得够快。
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

    /// 回归：DNS 已经吃掉 4 秒探测预算的一部分，而且前 3 个候选
    /// 安静地挂着（没有快速 RST 或 ICMP），只有第 4 个候选有响应。
    /// 按剩余预算自适应的错开间隔，仍必须让第 4 个候选有足够时间跑完。
    #[tokio::test]
    async fn probe_reaches_fourth_candidate_when_first_three_hang_after_slow_dns() {
        let cands: Vec<SocketAddr> = (1..=4).map(|i| sa(&format!("10.0.0.{i}:443"))).collect();
        let alive = cands[3];
        // 模拟 4.0 秒里 DNS 用了 3.2 秒，4 个候选只剩 800 毫秒。
        // （以前 3 * 1200 毫秒 = 3600 毫秒，第 4 个候选根本不会启动。）
        let remaining = Duration::from_millis(800);
        let stagger = probe_stagger(remaining, cands.len());
        assert!(
            stagger * 3 <= remaining / 2,
            "stagger {stagger:?} leaves <50% of {remaining:?} for the 4th candidate"
        );

        let got = race_candidates_within(&cands, remaining, |a| async move {
            if a == alive {
                // 第 4 个候选上比较真实的握手时延。
                tokio::time::sleep(Duration::from_millis(60)).await;
                Ok(a)
            } else {
                // 前 3 个候选永远黑洞，不会快速失败。
                std::future::pending::<Result<SocketAddr>>().await
            }
        })
        .await
        .expect("4th candidate must start and succeed within remaining budget");
        assert_eq!(got, alive);
        // 只剩 200 毫秒的紧预算（例如 DNS 用了 3.8 秒），前 3 个挂着，第 4 个要 80 毫秒握手：
        // `probe_stagger` 降到 `ZERO`，4 个候选一开始就一起发出，
        // 不会把预算耗在 Windows 大约 15.6 毫秒的定时器节拍上。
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

        // 相对绝对起点的错开排程（`remaining = 360ms`，大于 `PROBE_CONCURRENT_THRESHOLD`）：
        // 错开锚在 `origin + k * 40ms`（不是串起来的相对睡眠），所以
        // 第 4 个候选大约在 120 毫秒启动，80 毫秒握手仍能在 360 毫秒内完成。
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

    #[tokio::test]
    async fn dns_transient_error_retries_once_while_timeout_does_not() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 1. 首次快速返回 OS 错误，短等后第二次成功
        let calls = AtomicUsize::new(0);
        let got = resolve_with_transient_retry(
            "example.com:443",
            Duration::from_secs(1),
            Duration::from_millis(10),
            || {
                let n = calls.fetch_add(1, Ordering::Relaxed);
                async move {
                    if n == 0 {
                        Err(std::io::Error::other("transient mDNSResponder reset"))
                    } else {
                        Ok(vec![sa("1.2.3.4:443")])
                    }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(got, vec![sa("1.2.3.4:443")]);
        assert_eq!(calls.load(Ordering::Relaxed), 2);

        // 2. 超时不重试，避免双倍 4 秒卡顿
        let timeout_calls = AtomicUsize::new(0);
        let err = resolve_with_transient_retry(
            "slow.example.com:443",
            Duration::from_millis(30),
            Duration::from_millis(10),
            || {
                timeout_calls.fetch_add(1, Ordering::Relaxed);
                async { std::future::pending::<std::io::Result<Vec<SocketAddr>>>().await }
            },
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("超时"),
            "unexpected error: {err:#}"
        );
        assert_eq!(timeout_calls.load(Ordering::Relaxed), 1);
    }
}
