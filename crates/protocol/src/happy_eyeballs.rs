//! RFC 8305 Happy Eyeballs address-family interleaving and staggered TCP dial racing.
//!
//! Shared between the server outbound dialer (`server::dns`) and the client direct
//! dialer (`client::direct`) so neither pays a multi-second serial timeout when one
//! address family (commonly IPv6 without egress) black-holes SYNs.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::task::JoinSet;

/// RFC 8305 connection attempt stagger between candidate addresses.
pub const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(200);
/// Cap candidate attempts per dial after family interleaving.
pub const MAX_HAPPY_EYEBALLS_ATTEMPTS: usize = 8;

/// Interleave addresses by address family (RFC 8305 §4) while preserving OS preference
/// for the first address, so a black-holed IPv6 path immediately falls over to IPv4
/// on the second attempt instead of waiting through every AAAA record first.
pub fn interleave_by_family(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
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

/// Race candidate `addrs` using RFC 8305 staggered attempts up to `total`, advancing
/// immediately on fast failures and dropping all losing attempts as soon as one wins.
pub async fn connect_happy_eyeballs_with<T, F, Fut>(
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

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
}
