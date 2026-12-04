use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;

const COPY_BUF_SIZE: usize = 64 * 1024;

/// Copy bytes from `reader` to `writer` in 64 KB chunks, updating `counter` in real time
/// after every chunk instead of waiting for EOF.
///
/// Unlike `tokio::io::copy`, this:
/// 1. Keeps live throughput / traffic meters accurate during long-lived HTTP/2, YouTube,
///    or WebSocket TCP streams;
/// 2. Preserves all bytes already transferred even if the peer resets the connection.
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

/// Read one chunk from `reader`, arming `half_close_idle_timeout` once `peer_eof`
/// signals `true` (or its sender drops). While both directions are open, no timeout is
/// applied so healthy idle full-duplex connections (SSH, WebSocket, HTTP/2) stay alive.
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
                    // Sender dropped -> peer already finished; arm timeout immediately.
                    return match tokio::time::timeout(half_close_idle_timeout, reader.read(buf)).await {
                        Ok(r) => r,
                        Err(_) => Ok(0),
                    };
                }
            }
        }
    }
}

/// Like [`copy_with_counter`], but once the opposite direction signals EOF on `peer_eof`,
/// each subsequent read must make progress within `half_close_idle_timeout`.
///
/// This preserves legitimate half-closed flows (e.g., HTTP/1.0 requests that close their
/// write half before reading a multi-chunk response) while bounding zombie half-closed
/// streams and target socket FD exhaustion.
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

/// Bidirectional splice of two full-duplex streams with a half-close idle timeout:
/// while both sides are open no timeout applies; once either side hits EOF and shuts down
/// the opposite write half, the remaining direction must keep making progress within
/// `half_close_idle_timeout`.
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

        // Send first chunk WITHOUT closing the stream (simulating long-lived HTTP/2 / YouTube)
        src_w.write_all(&vec![b'A'; 400]).await.unwrap();
        let mut received = vec![0u8; 400];
        dst_r.read_exact(&mut received).await.unwrap();
        assert_eq!(
            counter.load(Ordering::Relaxed),
            400,
            "counter must update immediately while stream is still open"
        );

        // Drop destination reader to force a write error on next chunk (simulating TCP RST)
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

        // While peer is still open, task must NOT time out even past 80ms.
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(
            !copy_task.is_finished(),
            "full-duplex idle stream must not be killed before peer EOF"
        );

        // Once peer signals EOF and this side remains silent, it must exit after ~80ms.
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

        // Simulate HTTP/1.0: client already closed its write half before server responds.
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

        // Stream 4 chunks spaced 50ms apart (total 200ms > 120ms timeout): each chunk resets idle timer.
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

        // Close side A while side B stays completely silent forever.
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
