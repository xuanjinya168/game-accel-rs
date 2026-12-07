//! RFC 8305 Happy Eyeballs：按地址族交错，并错开 TCP 拨号竞速。
//! 服务端出站拨号（`server::dns`）和客户端直连拨号（`client::direct`）共用，
//! 这样某一地址族（常见是没有出口的 IPv6）把 SYN 黑洞掉时，不必串行等好几秒。

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::task::JoinSet;

/// RFC 8305 里，相邻候选地址之间的连接尝试错开间隔。
pub const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(200);
/// 地址族交错之后，单次拨号最多尝试这么多个候选。
pub const MAX_HAPPY_EYEBALLS_ATTEMPTS: usize = 8;

/// 按地址族交错地址（RFC 8305 §4），同时保留操作系统对第一个地址的偏好。
/// 这样 IPv6 路径被黑洞时，第二次尝试立刻落到 IPv4，而不是先把每条 AAAA 记录等完。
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

/// 用 RFC 8305 的错开尝试去竞速 `addrs`，最多 `total` 个。快速失败立刻推进，
/// 有一个成功就把其余失败的尝试全部丢掉。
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

    // 第一个候选立刻开始。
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
                            // RFC 8305：快速失败时立刻推进，而不是把错开间隔等完。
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
