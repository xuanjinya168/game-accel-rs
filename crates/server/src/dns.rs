//! Process-wide DNS cache (positive + negative + singleflight) and RFC 8305
//! Happy Eyeballs outbound TCP dialer.
//!
//! glibc `getaddrinfo` does not cache, so without this every proxied TCP connection
//! and every domain-targeted UDP packet paid a full DNS round trip (often 10–50 ms,
//! more on a cold resolver) before the target was even dialed.

use dashmap::DashMap;
use protocol::frame::TargetAddr;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::JoinSet;

/// Positive cache lifetime. `getaddrinfo` exposes no TTL; 2 minutes is short enough
/// to follow CDN/DNS changes and long enough to cover a page load and its subresources.
const CACHE_TTL: Duration = Duration::from_secs(120);
/// Short negative cache lifetime for definitive failures (e.g. NXDOMAIN) so typos and
/// blocked ad/tracker domains do not hammer the resolver on every reconnect.
const NEG_CACHE_TTL: Duration = Duration::from_secs(20);
const CACHE_MAX_ENTRIES: usize = 8192;
/// Upper bound for a single spawned OS `lookup_host` call inside singleflight.
const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(8);
/// RFC 8305 connection attempt stagger between candidate addresses.
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(200);
/// Cap candidate attempts per dial after family interleaving.
const MAX_HAPPY_EYEBALLS_ATTEMPTS: usize = 8;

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
    !matches!(
        kind,
        io::ErrorKind::TimedOut | io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
    )
}

fn insert_cache(cache: &DnsCache, key: String, entry: CacheEntry) {
    if cache.len() >= CACHE_MAX_ENTRIES {
        cache.retain(|_, (e, ts)| is_cache_fresh(e, *ts));
        if cache.len() >= CACHE_MAX_ENTRIES {
            cache.clear();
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

    // Singleflight: coalesce concurrent cold lookups for the same domain into one spawned task.
    // Spawning isolates the lookup from any individual caller's cancellation/timeout.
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

/// Resolve `host:port`, serving fresh answers from the positive/negative cache and
/// coalescing concurrent cold lookups via singleflight.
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

/// Drop a cached answer (e.g. every resolved address refused the connection).
pub fn invalidate(host: &str) {
    CACHE.remove(&host.trim().trim_end_matches('.').to_ascii_lowercase());
}

/// Interleave addresses by address family (RFC 8305 §4) while preserving OS preference
/// for the first address, so a black-holed IPv6 path immediately falls over to IPv4
/// on the second attempt instead of waiting through every AAAA record first.
fn interleave_by_family(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    if addrs.len() <= 2 {
        return addrs;
    }
    let first_is_v6 = addrs[0].is_ipv6();
    let mut primary = Vec::with_capacity(addrs.len());
    let mut secondary = Vec::with_capacity(addrs.len());
    for addr in addrs {
        if addr.is_ipv6() == first_is_v6 {
            primary.push(addr);
        } else {
            secondary.push(addr);
        }
    }
    let mut out = Vec::with_capacity(primary.len() + secondary.len());
    let mut p = primary.into_iter();
    let mut s = secondary.into_iter();
    loop {
        match (p.next(), s.next()) {
            (Some(a), Some(b)) => {
                out.push(a);
                out.push(b);
            }
            (Some(a), None) => out.push(a),
            (None, Some(b)) => out.push(b),
            (None, None) => break,
        }
    }
    out
}

fn configure_outbound_tcp(tcp: &TcpStream) {
    let _ = tcp.set_nodelay(true);
    let sock = socket2::SockRef::from(tcp);
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15));
    let _ = sock.set_tcp_keepalive(&ka);
}

async fn connect_happy_eyeballs_with<T, F, Fut>(
    addrs: Vec<SocketAddr>,
    total: Duration,
    stagger_delay: Duration,
    dial_fn: F,
) -> io::Result<T>
where
    T: Send + 'static,
    F: Fn(SocketAddr) -> Fut + Copy + Send + 'static,
    Fut: Future<Output = io::Result<T>> + Send + 'static,
{
    let mut ordered = interleave_by_family(addrs);
    ordered.truncate(MAX_HAPPY_EYEBALLS_ATTEMPTS);
    if ordered.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no target addresses to connect",
        ));
    }

    let deadline = tokio::time::Instant::now() + total;
    let mut join_set: JoinSet<io::Result<T>> = JoinSet::new();
    let mut next_idx = 0usize;
    let mut last_err: Option<io::Error> = None;

    // Start the first candidate immediately.
    let first = ordered[next_idx];
    next_idx += 1;
    join_set.spawn(dial_fn(first));

    let stagger = tokio::time::sleep(stagger_delay);
    tokio::pin!(stagger);

    while !join_set.is_empty() || next_idx < ordered.len() {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline - now;

        if next_idx < ordered.len() {
            tokio::select! {
                res = join_set.join_next(), if !join_set.is_empty() => {
                    match res {
                        Some(Ok(Ok(conn))) => return Ok(conn),
                        Some(Ok(Err(e))) => {
                            last_err = Some(e);
                            // RFC 8305: advance immediately on fast failure instead of waiting out the stagger.
                            let addr = ordered[next_idx];
                            next_idx += 1;
                            join_set.spawn(dial_fn(addr));
                            stagger.as_mut().reset(tokio::time::Instant::now() + stagger_delay);
                        }
                        Some(Err(_)) | None => {}
                    }
                }
                _ = &mut stagger => {
                    let addr = ordered[next_idx];
                    next_idx += 1;
                    join_set.spawn(dial_fn(addr));
                    stagger.as_mut().reset(tokio::time::Instant::now() + stagger_delay);
                }
                _ = tokio::time::sleep(remaining) => {
                    break;
                }
            }
        } else {
            match tokio::time::timeout(remaining, join_set.join_next()).await {
                Ok(Some(Ok(Ok(conn)))) => return Ok(conn),
                Ok(Some(Ok(Err(e)))) => last_err = Some(e),
                Ok(Some(Err(_))) => {}
                Ok(None) | Err(_) => break,
            }
        }
    }

    Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "connect timed out")))
}

/// Dial `target` within `total` (DNS included) using RFC 8305 Happy Eyeballs
/// address racing and unified outbound `TCP_NODELAY` + `TCP_KEEPALIVE` tuning.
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

    #[tokio::test]
    async fn ip_literals_bypass_dns_and_localhost_is_cached() {
        let v = resolve("127.0.0.1", 80).await.unwrap();
        assert_eq!(v, vec!["127.0.0.1:80".parse::<SocketAddr>().unwrap()]);
        let v6 = resolve("[::1]", 443).await.unwrap();
        assert_eq!(v6, vec!["[::1]:443".parse::<SocketAddr>().unwrap()]);

        let first = resolve("localhost", 8080).await.unwrap();
        assert!(!first.is_empty() && first.iter().all(|a| a.port() == 8080));
        assert!(CACHE.contains_key("localhost"));
        // Cached entry is port-independent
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
    async fn negative_cache_stores_definitive_errors_but_not_timeouts() {
        static TEST_CACHE: LazyLock<DnsCache> = LazyLock::new(DashMap::new);
        static TEST_INFLIGHT: LazyLock<InflightMap> = LazyLock::new(DashMap::new);

        // Definitive NXDOMAIN/NotFound is cached.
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

        // Transient TimedOut must NOT be cached.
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

    #[test]
    fn interleave_by_family_alternates_v6_and_v4() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let input = vec![
            a("[2001:db8::1]:443"),
            a("[2001:db8::2]:443"),
            a("1.1.1.1:443"),
            a("8.8.8.8:443"),
        ];
        assert_eq!(
            interleave_by_family(input),
            vec![
                a("[2001:db8::1]:443"),
                a("1.1.1.1:443"),
                a("[2001:db8::2]:443"),
                a("8.8.8.8:443"),
            ]
        );
    }

    #[tokio::test]
    async fn happy_eyeballs_races_around_blackholed_first_address() {
        let blackhole: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let blackhole2: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let healthy_v4: SocketAddr = "1.1.1.1:443".parse().unwrap();

        let started = Instant::now();
        let winner = connect_happy_eyeballs_with(
            vec![blackhole, blackhole2, healthy_v4],
            Duration::from_secs(5),
            Duration::from_millis(60),
            move |addr| async move {
                if addr.is_ipv6() {
                    // Simulate black-holed IPv6 path
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    Err(io::Error::new(io::ErrorKind::TimedOut, "blackholed"))
                } else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    Ok(addr)
                }
            },
        )
        .await
        .unwrap();

        assert_eq!(winner, healthy_v4);
        assert!(
            started.elapsed() < Duration::from_millis(400),
            "Happy Eyeballs should win on IPv4 after one stagger delay, took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn connect_tcp_sets_nodelay_and_handles_refusal() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_addr = listener.local_addr().unwrap();
        // Unbound loopback port refuses immediately
        let refused = TargetAddr::Ip("127.0.0.1:1".parse().unwrap());
        assert!(connect_tcp(&refused, Duration::from_secs(2)).await.is_err());

        let ok = TargetAddr::Ip(ok_addr);
        let stream = connect_tcp(&ok, Duration::from_secs(2)).await.unwrap();
        assert!(stream.nodelay().unwrap());
    }
}
