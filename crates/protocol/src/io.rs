use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;

const COPY_BUF_SIZE: usize = 64 * 1024;

/// 以 64 KB 一块把字节从 `reader` 拷到 `writer`，每块结束就更新 `counter`，而不是等到 EOF。
/// 和 `tokio::io::copy` 不同，这里：
/// 1. 长连接（HTTP/2、YouTube、WebSocket 这类 TCP 流）进行中，吞吐和流量计也是准的；
/// 2. 对端重置连接时，已经传过的字节仍然保留。
pub async fn copy_with_counter<R, W>(reader: &mut R, writer: &mut W, counter: &AtomicU64) -> u64
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; COPY_BUF_SIZE];
    let mut total = 0u64;
    loop {
        match reader.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if writer.write_all(&buf[..n]).await.is_err() {
                    break;
                }
                let n64 = n as u64;
                counter.fetch_add(n64, Ordering::Relaxed);
                total += n64;
            }
            Err(_) => break,
        }
    }
    total
}

/// 从 `reader` 读一块。`peer_eof` 变成 `true`（或其发送端被丢掉）之后，才套上 `half_close_idle_timeout`。
/// 两个方向都还开着时不设超时，这样空闲的全双工连接（SSH、WebSocket、HTTP/2）不会被掐掉。
pub async fn read_with_half_close_idle<R>(
    reader: &mut R,
    buf: &mut [u8],
    peer_eof: &mut watch::Receiver<bool>,
    half_close_idle_timeout: Duration,
) -> std::io::Result<usize>
where
    R: AsyncRead + Unpin,
{
    loop {
        if *peer_eof.borrow_and_update() {
            return match tokio::time::timeout(half_close_idle_timeout, reader.read(buf)).await {
                Ok(r) => r,
                Err(_) => Ok(0),
            };
        }
        tokio::select! {
            r = reader.read(buf) => return r,
            res = peer_eof.changed() => {
                if res.is_err() {
                    // 发送端被丢掉：对端已经结束，立刻开始计超时。
                    return match tokio::time::timeout(half_close_idle_timeout, reader.read(buf)).await {
                        Ok(r) => r,
                        Err(_) => Ok(0),
                    };
                }
            }
        }
    }
}

/// 和 [`copy_with_counter`] 一样，但另一方向在 `peer_eof` 上发出 EOF 之后，
/// 后续每次读都必须在 `half_close_idle_timeout` 内有进展。
/// 这样合法的半关闭流还能走完（例如 HTTP/1.0 先关掉写半边，再读多块响应），
/// 同时限制僵尸半关闭流把目标套接字 FD 耗尽。
pub async fn copy_with_counter_half_close<R, W>(
    reader: &mut R,
    writer: &mut W,
    counter: &AtomicU64,
    peer_eof: &mut watch::Receiver<bool>,
    half_close_idle_timeout: Duration,
) -> u64
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; COPY_BUF_SIZE];
    let mut total = 0u64;
    loop {
        match read_with_half_close_idle(reader, &mut buf, peer_eof, half_close_idle_timeout).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if writer.write_all(&buf[..n]).await.is_err() {
                    break;
                }
                let n64 = n as u64;
                counter.fetch_add(n64, Ordering::Relaxed);
                total += n64;
            }
        }
    }
    total
}

/// 两条全双工流的双向拼接，带半关闭空闲超时：
/// 两边都开着时不设超时；任一边遇到 EOF 并关掉对面的写半边之后，
/// 剩下的方向必须在 `half_close_idle_timeout` 内持续有进展。
pub async fn splice_half_close<A, B>(a: A, b: B, half_close_idle_timeout: Duration)
where
    A: AsyncRead + AsyncWrite + Send + 'static,
    B: AsyncRead + AsyncWrite + Send + 'static,
{
    let (mut a_read, mut a_write) = tokio::io::split(a);
    let (mut b_read, mut b_write) = tokio::io::split(b);
    let (a2b_eof_tx, mut a2b_eof_rx) = watch::channel(false);
    let (b2a_eof_tx, mut b2a_eof_rx) = watch::channel(false);

    let a2b = tokio::spawn(async move {
        let mut buf = vec![0u8; COPY_BUF_SIZE];
        loop {
            match read_with_half_close_idle(
                &mut a_read,
                &mut buf,
                &mut b2a_eof_rx,
                half_close_idle_timeout,
            )
            .await
            {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if b_write.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = b_write.shutdown().await;
        let _ = a2b_eof_tx.send(true);
    });

    let b2a = tokio::spawn(async move {
        let mut buf = vec![0u8; COPY_BUF_SIZE];
        loop {
            match read_with_half_close_idle(
                &mut b_read,
                &mut buf,
                &mut a2b_eof_rx,
                half_close_idle_timeout,
            )
            .await
            {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if a_write.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = a_write.shutdown().await;
        let _ = b2a_eof_tx.send(true);
    });

    let _ = tokio::join!(a2b, b2a);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Instant;
    use tokio::io::duplex;

    #[tokio::test]
    async fn updates_counter_before_eof_and_keeps_bytes_on_reset() {
        let (mut src_w, mut src_r) = duplex(1024);
        let (mut dst_w, mut dst_r) = duplex(1024);
        let counter = Arc::new(AtomicU64::new(0));
        let counter_bg = counter.clone();

        let copy_task =
            tokio::spawn(
                async move { copy_with_counter(&mut src_r, &mut dst_w, &counter_bg).await },
            );

        // 先发第一块，不关流（模拟长连接的 HTTP/2 / YouTube）
        src_w.write_all(&vec![b'A'; 400]).await.unwrap();
        let mut received = vec![0u8; 400];
        dst_r.read_exact(&mut received).await.unwrap();
        assert_eq!(
            counter.load(Ordering::Relaxed),
            400,
            "counter must update immediately while stream is still open"
        );

        // 丢掉目的端的 reader，让下一块写入出错（模拟 TCP RST）
        drop(dst_r);
        let _ = src_w.write_all(&[b'B'; 200]).await;
        drop(src_w);

        let total = copy_task.await.unwrap();
        assert!(
            total >= 400,
            "already-delivered bytes must not be lost on error"
        );
        assert_eq!(counter.load(Ordering::Relaxed), total);
    }

    #[tokio::test]
    async fn half_close_idle_timeout_reaps_silent_peer() {
        let (_src_w, mut src_r) = duplex(1024);
        let (mut dst_w, _dst_r) = duplex(1024);
        let counter = Arc::new(AtomicU64::new(0));
        let (peer_eof_tx, mut peer_eof_rx) = watch::channel(false);

        let c = counter.clone();
        let copy_task = tokio::spawn(async move {
            copy_with_counter_half_close(
                &mut src_r,
                &mut dst_w,
                &c,
                &mut peer_eof_rx,
                Duration::from_millis(80),
            )
            .await
        });

        // 对端还开着时，即使过了 80ms，任务也不得超时。
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(
            !copy_task.is_finished(),
            "full-duplex idle stream must not be killed before peer EOF"
        );

        // 对端发出 EOF 之后这一侧一直沉默，大约 80ms 后必须退出。
        let started = Instant::now();
        let _ = peer_eof_tx.send(true);
        let total = tokio::time::timeout(Duration::from_secs(1), copy_task)
            .await
            .expect("half-closed idle stream should be reaped")
            .unwrap();
        assert_eq!(total, 0);
        assert!(started.elapsed() >= Duration::from_millis(60));
    }

    #[tokio::test]
    async fn half_close_allows_streaming_response_after_peer_eof() {
        let (mut src_w, mut src_r) = duplex(1024);
        let (mut dst_w, mut dst_r) = duplex(1024);
        let counter = Arc::new(AtomicU64::new(0));
        let (peer_eof_tx, mut peer_eof_rx) = watch::channel(false);

        // 模拟 HTTP/1.0：服务端响应之前，客户端已经关掉自己的写半边。
        let _ = peer_eof_tx.send(true);

        let c = counter.clone();
        let copy_task = tokio::spawn(async move {
            copy_with_counter_half_close(
                &mut src_r,
                &mut dst_w,
                &c,
                &mut peer_eof_rx,
                Duration::from_millis(120),
            )
            .await
        });

        // 4 块间隔 50ms（一共 200ms，大于 120ms 超时）：每一块都会重置空闲计时。
        let mut received = vec![0u8; 64];
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            src_w.write_all(&[b'X'; 64]).await.unwrap();
            dst_r.read_exact(&mut received).await.unwrap();
        }
        drop(src_w);

        let total = copy_task.await.unwrap();
        assert_eq!(total, 256);
        assert_eq!(counter.load(Ordering::Relaxed), 256);
    }

    #[tokio::test]
    async fn splice_half_close_reaps_zombie_peer_after_one_side_closes() {
        let (mut a_peer, a_end) = duplex(1024);
        let (_b_peer, b_end) = duplex(1024);

        let task = tokio::spawn(splice_half_close(a_end, b_end, Duration::from_millis(80)));

        // 关掉 A 侧，B 侧一直完全沉默。
        a_peer.shutdown().await.unwrap();
        drop(a_peer);

        let started = Instant::now();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("splice_half_close should reap half-closed silent peer")
            .unwrap();
        assert!(started.elapsed() >= Duration::from_millis(60));
    }
}
