//! 进程级 DNS 缓存（正向、负向、单飞）和 RFC 8305 Happy Eyeballs 出站 TCP 拨号。
//! glibc 的 `getaddrinfo` 不缓存，没有这个的话每条被代理的 TCP 连接、
//! 每个以域名为目标的 UDP 包，都要在拨目标之前付一整次 DNS 往返
//! （常常 10 到 50 毫秒，解析器冷的时候更久）。

use dashmap::DashMap;
use protocol::frame::TargetAddr;
use protocol::happy_eyeballs::{HAPPY_EYEBALLS_DELAY, connect_happy_eyeballs_with};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::watch;

/// 正向缓存的寿命。`getaddrinfo` 不暴露 TTL；2 分钟短到能跟上 CDN 和 DNS 变化，
/// 又长到能盖住一次页面加载和它的子资源。
const CACHE_TTL: Duration = Duration::from_secs(120);
/// 确定性失败（例如 NXDOMAIN）的短负向缓存寿命，这样拼写错误和被拦的广告或跟踪域名
/// 不会在每次重连时都打解析器。
const NEG_CACHE_TTL: Duration = Duration::from_secs(20);
const CACHE_MAX_ENTRIES: usize = 8192;
/// 单飞里一次拉起的操作系统 `lookup_host` 调用的上限。
const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Clone)]
enum CacheEntry {
    Positive(Arc<[IpAddr]>),
    Negative(io::ErrorKind, String),
}

type ResolveOutcome = std::result::Result<Arc<[IpAddr]>, (io::ErrorKind, String)>;
type DnsCache = DashMap<String, (CacheEntry, Instant)>;
type InflightMap = DashMap<String, watch::Receiver<Option<ResolveOutcome>>>;

static CACHE: LazyLock<DnsCache> = LazyLock::new(DashMap::new);
static INFLIGHT: LazyLock<InflightMap> = LazyLock::new(DashMap::new);

fn is_cache_fresh(entry: &CacheEntry, inserted_at: Instant) -> bool {
    let ttl = match entry {
        CacheEntry::Positive(_) => CACHE_TTL,
        CacheEntry::Negative(_, _) => NEG_CACHE_TTL,
    };
    inserted_at.elapsed() < ttl
}

fn should_negative_cache(kind: io::ErrorKind) -> bool {
    // 系统解析器也可能以 Other 返回临时故障，不能让网络恢复后继续命中失败缓存。
    matches!(kind, io::ErrorKind::NotFound | io::ErrorKind::InvalidInput)
}

fn insert_cache(cache: &DnsCache, key: String, entry: CacheEntry) {
    if cache.len() >= CACHE_MAX_ENTRIES {
        let mut sample: Vec<_> = cache
            .iter()
            .take(256)
            .map(|entry| {
                let (value, ts) = entry.value();
                ((is_cache_fresh(value, *ts), *ts), entry.key().clone())
            })
            .collect();
        sample.sort_unstable_by_key(|entry| entry.0);
        for ((_, ts), stale) in sample.into_iter().take(64) {
            cache.remove_if(&stale, |_, entry| entry.1 == ts);
        }
    }
    cache.insert(key, (entry, Instant::now()));
}

async fn resolve_with_loader<F, Fut>(
    cache: &'static DnsCache,
    inflight: &'static InflightMap,
    key: String,
    port: u16,
    loader: F,
) -> io::Result<Vec<SocketAddr>>
where
    F: FnOnce(String) -> Fut + Send + 'static,
    Fut: Future<Output = io::Result<Vec<IpAddr>>> + Send + 'static,
{
    if let Some(hit) = cache.get(&key)
        && is_cache_fresh(&hit.0, hit.1)
    {
        return match &hit.0 {
            CacheEntry::Positive(ips) => {
                Ok(ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect())
            }
            CacheEntry::Negative(kind, msg) => Err(io::Error::new(*kind, msg.clone())),
        };
    }

    // 单飞：同一个域名并发的冷查询合并成一个拉起的任务。
    // 拉起之后，查询和任何一个调用方的取消或超时都隔开。
    let mut rx = match inflight.entry(key.clone()) {
        dashmap::mapref::entry::Entry::Occupied(e) => e.get().clone(),
        dashmap::mapref::entry::Entry::Vacant(v) => {
            let (tx, rx) = watch::channel::<Option<ResolveOutcome>>(None);
            v.insert(rx.clone());
            let lookup_key = key.clone();
            tokio::spawn(async move {
                let res: ResolveOutcome = match tokio::time::timeout(
                    DNS_LOOKUP_TIMEOUT,
                    loader(lookup_key.clone()),
                )
                .await
                {
                    Ok(Ok(ips)) if !ips.is_empty() => {
                        let arc: Arc<[IpAddr]> = ips.into();
                        insert_cache(cache, lookup_key.clone(), CacheEntry::Positive(arc.clone()));
                        Ok(arc)
                    }
                    Ok(Ok(_)) => {
                        let msg = format!("no addresses for {lookup_key}");
                        insert_cache(
                            cache,
                            lookup_key.clone(),
                            CacheEntry::Negative(io::ErrorKind::NotFound, msg.clone()),
                        );
                        Err((io::ErrorKind::NotFound, msg))
                    }
                    Ok(Err(e)) => {
                        let kind = e.kind();
                        let msg = e.to_string();
                        if should_negative_cache(kind) {
                            insert_cache(
                                cache,
                                lookup_key.clone(),
                                CacheEntry::Negative(kind, msg.clone()),
                            );
                        }
                        Err((kind, msg))
                    }
                    Err(_) => Err((
                        io::ErrorKind::TimedOut,
                        format!("dns resolve {lookup_key} timed out"),
                    )),
                };
                let _ = tx.send(Some(res));
                inflight.remove(&lookup_key);
            });
            rx
        }
    };

    let outcome = rx
        .wait_for(|v| v.is_some())
        .await
        .map_err(|_| io::Error::other("dns lookup worker cancelled"))?
        .clone()
        .expect("wait_for guaranteed Some");

    match outcome {
        Ok(ips) => Ok(ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect()),
        Err((kind, msg)) => Err(io::Error::new(kind, msg)),
    }
}

/// 解析 `host:port`。新鲜答案从正向或负向缓存给，并发的冷查询用单飞合并。
pub async fn resolve(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let host = host.trim().trim_end_matches('.');
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let key = host.to_ascii_lowercase();
    resolve_with_loader(&CACHE, &INFLIGHT, key, port, |k| async move {
        let mut ips: Vec<IpAddr> = Vec::new();
        for addr in tokio::net::lookup_host((k.as_str(), 0)).await? {
            if !ips.contains(&addr.ip()) {
                ips.push(addr.ip());
            }
        }
        Ok(ips)
    })
    .await
}

/// 丢掉一条缓存的答案（例如解析出的每个地址都拒绝了连接）。
pub fn invalidate(host: &str) {
    CACHE.remove(&host.trim().trim_end_matches('.').to_ascii_lowercase());
}

fn configure_outbound_tcp(tcp: &TcpStream) {
    let _ = tcp.set_nodelay(true);
    let sock = socket2::SockRef::from(tcp);
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15));
    let _ = sock.set_tcp_keepalive(&ka);
}

/// 在 `total` 内拨 `target`（含 DNS），用 RFC 8305 Happy Eyeballs 做地址竞速，
/// 并统一调出站的 `TCP_NODELAY` 和 `TCP_KEEPALIVE`。
pub async fn connect_tcp(target: &TargetAddr, total: Duration) -> io::Result<TcpStream> {
    let deadline = Instant::now() + total;
    let addrs = match target {
        TargetAddr::Ip(addr) => vec![*addr],
        TargetAddr::Domain(host, port) => tokio::time::timeout(total, resolve(host, *port))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dns resolve timed out"))??,
    };

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "connect timed out"));
    }

    match connect_happy_eyeballs_with(addrs, remaining, HAPPY_EYEBALLS_DELAY, TcpStream::connect)
        .await
    {
        Ok(stream) => {
            configure_outbound_tcp(&stream);
            Ok(stream)
        }
        Err(e) => {
            if let TargetAddr::Domain(host, _) = target {
                invalidate(host);
            }
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::task::JoinSet;

    #[test]
    fn capacity_pressure_preserves_most_live_answers() {
        let cache = DnsCache::new();
        let answer = CacheEntry::Positive(Arc::from([IpAddr::from([127, 0, 0, 1])]));
        for i in 0..CACHE_MAX_ENTRIES {
            cache.insert(i.to_string(), (answer.clone(), Instant::now()));
        }
        insert_cache(&cache, "new".into(), answer);
        assert_eq!(cache.len(), CACHE_MAX_ENTRIES - 63);
        assert!(cache.contains_key("new"));
    }

    #[tokio::test]
    async fn ip_literals_bypass_dns_and_localhost_is_cached() {
        let v = resolve("127.0.0.1", 80).await.unwrap();
        assert_eq!(v, vec!["127.0.0.1:80".parse::<SocketAddr>().unwrap()]);
        let v6 = resolve("[::1]", 443).await.unwrap();
        assert_eq!(v6, vec!["[::1]:443".parse::<SocketAddr>().unwrap()]);

        let first = resolve("localhost", 8080).await.unwrap();
        assert!(!first.is_empty() && first.iter().all(|a| a.port() == 8080));
        assert!(CACHE.contains_key("localhost"));
        // 缓存项和端口无关
        let second = resolve("LOCALHOST.", 9090).await.unwrap();
        assert!(second.iter().all(|a| a.port() == 9090));
        assert_eq!(first.len(), second.len());
    }

    #[tokio::test]
    async fn singleflight_deduplicates_concurrent_lookups() {
        static TEST_CACHE: LazyLock<DnsCache> = LazyLock::new(DashMap::new);
        static TEST_INFLIGHT: LazyLock<InflightMap> = LazyLock::new(DashMap::new);
        let calls = Arc::new(AtomicUsize::new(0));

        let mut tasks = JoinSet::new();
        for _ in 0..10 {
            let c = calls.clone();
            tasks.spawn(async move {
                resolve_with_loader(
                    &TEST_CACHE,
                    &TEST_INFLIGHT,
                    "singleflight.test".to_string(),
                    443,
                    move |_| {
                        let c = c.clone();
                        async move {
                            c.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(40)).await;
                            Ok(vec!["1.2.3.4".parse::<IpAddr>().unwrap()])
                        }
                    },
                )
                .await
            });
        }

        while let Some(res) = tasks.join_next().await {
            let addrs = res.unwrap().unwrap();
            assert_eq!(addrs, vec!["1.2.3.4:443".parse::<SocketAddr>().unwrap()]);
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "10 concurrent cold lookups must coalesce into exactly 1 upstream resolve"
        );
    }

    #[tokio::test]
    async fn dns_recovers_immediately_after_network_failure() {
        static CACHE: LazyLock<DnsCache> = LazyLock::new(DashMap::new);
        static INFLIGHT: LazyLock<InflightMap> = LazyLock::new(DashMap::new);
        let key = "recover.test";
        let result = resolve_with_loader(&CACHE, &INFLIGHT, key.into(), 53, |_| async {
            Err(io::Error::from(io::ErrorKind::NetworkUnreachable))
        })
        .await;
        assert_eq!(
            result.unwrap_err().kind(),
            io::ErrorKind::NetworkUnreachable
        );
        let ip = IpAddr::from([127, 0, 0, 1]);
        let recovered =
            resolve_with_loader(&CACHE, &INFLIGHT, key.into(), 53, move |_| async move {
                Ok(vec![ip])
            })
            .await
            .unwrap();
        assert_eq!(recovered, vec![SocketAddr::new(ip, 53)]);
        assert!(!should_negative_cache(io::ErrorKind::Other));
    }

    #[tokio::test]
    async fn negative_cache_stores_definitive_errors_but_not_timeouts() {
        static TEST_CACHE: LazyLock<DnsCache> = LazyLock::new(DashMap::new);
        static TEST_INFLIGHT: LazyLock<InflightMap> = LazyLock::new(DashMap::new);

        // 确定的 NXDOMAIN 或 NotFound 会被缓存。
        let calls = Arc::new(AtomicUsize::new(0));
        for _ in 0..3 {
            let c = calls.clone();
            let err = resolve_with_loader(
                &TEST_CACHE,
                &TEST_INFLIGHT,
                "nxdomain.test".to_string(),
                443,
                move |_| {
                    let c = c.clone();
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        Err(io::Error::new(io::ErrorKind::NotFound, "nxdomain"))
                    }
                },
            )
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::NotFound);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 暂时的 TimedOut 不得缓存。
        let timeout_calls = Arc::new(AtomicUsize::new(0));
        for _ in 0..2 {
            let c = timeout_calls.clone();
            let err = resolve_with_loader(
                &TEST_CACHE,
                &TEST_INFLIGHT,
                "flaky.test".to_string(),
                443,
                move |_| {
                    let c = c.clone();
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        Err(io::Error::new(io::ErrorKind::TimedOut, "upstream timeout"))
                    }
                },
            )
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        }
        assert_eq!(timeout_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn connect_tcp_sets_nodelay_and_handles_refusal() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_addr = listener.local_addr().unwrap();
        // 没绑定的回环端口会立刻拒绝
        let refused = TargetAddr::Ip("127.0.0.1:1".parse().unwrap());
        assert!(connect_tcp(&refused, Duration::from_secs(2)).await.is_err());

        let ok = TargetAddr::Ip(ok_addr);
        let stream = connect_tcp(&ok, Duration::from_secs(2)).await.unwrap();
        assert!(stream.nodelay().unwrap());
    }
}
