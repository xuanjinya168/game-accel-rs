use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;

const INITIAL_COPY_SIZE: usize = 8 * 1024;
const COPY_BUF_SIZE: usize = 64 * 1024;

/// 空闲和短连接只分配 8 KiB，满读才逐级扩容。旧块已完整写出，不必复制。
pub struct RelayBuffer(Vec<u8>);

impl Default for RelayBuffer {
    fn default() -> Self {
        Self(vec![0; INITIAL_COPY_SIZE])
    }
}

impl RelayBuffer {
    pub fn bytes(&mut self) -> &mut [u8] {
        &mut self.0
    }

    pub fn consumed(&mut self, n: usize) {
        if n == self.0.len() && n < COPY_BUF_SIZE {
            self.0 = vec![0; (n * 2).min(COPY_BUF_SIZE)];
        }
    }
}

/// 以最大 64 KiB 一块把字节从 `reader` 拷到 `writer`，每块结束就更新 `counter`，而不是等到 EOF。
/// 和 `tokio::io::copy` 不同，这里：
/// 1. 长连接（HTTP/2、YouTube、WebSocket 这类 TCP 流）进行中，吞吐和流量计也是准的；
/// 2. 对端重置连接时，已经传过的字节仍然保留。
pub async fn copy_with_counter<R, W>(reader: &mut R, writer: &mut W, counter: &AtomicU64) -> u64
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = RelayBuffer::default();
    let mut total = 0u64;
    loop {
        match reader.read(buf.bytes()).await {
            Ok(0) => break,
            Ok(n) => {
                if writer.write_all(&buf.bytes()[..n]).await.is_err() {
                    break;
                }
                buf.consumed(n);
                let n64 = n as u64;
                counter.fetch_add(n64, Ordering::Relaxed);
                total += n64;
            }
            Err(_) => break,
        }
    }
    total
}

/// 先等单次 I/O 或对向 EOF。对向关闭后，给同一个尚未完成的操作加上空闲期限。
/// 保留原 future，切换计时状态时不重复执行已经产生副作用的操作。
async fn progress_or_idle(
    operation: impl Future<Output = std::io::Result<usize>>,
    peer_eof: &mut watch::Receiver<bool>,
    idle: Duration,
) -> std::io::Result<usize> {
    tokio::pin!(operation);
    if !*peer_eof.borrow() {
        tokio::select! {
            biased;
            result = &mut operation => return result,
            _ = peer_eof.wait_for(|eof| *eof) => {}
        }
    }
    tokio::time::timeout(idle, operation).await.unwrap_or(Ok(0))
}

/// 对向 EOF 或通知通道关闭后，读取停滞达到空闲期限时返回 0。
pub async fn read_with_half_close_idle<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    peer_eof: &mut watch::Receiver<bool>,
    idle: Duration,
) -> std::io::Result<usize> {
    progress_or_idle(reader.read(buf), peer_eof, idle).await
}

/// 每次成功写入都重置半关闭空闲计时。发生错误或超时时仍记录已经交付的字节。
pub async fn write_with_half_close_idle<W: AsyncWrite + Unpin>(
    writer: &mut W,
    buf: &[u8],
    counter: Option<&AtomicU64>,
    peer_eof: &mut watch::Receiver<bool>,
    idle: Duration,
) -> usize {
    let mut written = 0;
    while written < buf.len() {
        match progress_or_idle(writer.write(&buf[written..]), peer_eof, idle).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                written += n;
                if let Some(counter) = counter {
                    counter.fetch_add(n as u64, Ordering::Relaxed);
                }
            }
        }
    }
    written
}

async fn copy_half_close<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    counter: Option<&AtomicU64>,
    peer_eof: &mut watch::Receiver<bool>,
    idle: Duration,
) -> u64 {
    let mut buf = RelayBuffer::default();
    let mut total = 0;
    loop {
        match read_with_half_close_idle(reader, buf.bytes(), peer_eof, idle).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let written =
                    write_with_half_close_idle(writer, &buf.bytes()[..n], counter, peer_eof, idle)
                        .await;
                total += written as u64;
                if written < n {
                    break;
                }
                buf.consumed(n);
            }
        }
    }
    total
}

/// 和 [`copy_with_counter`] 一样，对向 EOF 后读写均须持续取得进展。
pub async fn copy_with_counter_half_close<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    counter: &AtomicU64,
    peer_eof: &mut watch::Receiver<bool>,
    idle: Duration,
) -> u64 {
    copy_half_close(reader, writer, Some(counter), peer_eof, idle).await
}

/// 两个方向共同归属于调用方，取消拼接时同时释放两边的套接字。
pub async fn splice_half_close<A, B>(a: A, b: B, idle: Duration)
where
    A: AsyncRead + AsyncWrite,
    B: AsyncRead + AsyncWrite,
{
    let (mut a_read, mut a_write) = tokio::io::split(a);
    let (mut b_read, mut b_write) = tokio::io::split(b);
    let (a2b_eof_tx, mut a2b_eof_rx) = watch::channel(false);
    let (b2a_eof_tx, mut b2a_eof_rx) = watch::channel(false);
    let a2b = async {
        copy_half_close(&mut a_read, &mut b_write, None, &mut b2a_eof_rx, idle).await;
        let _ = a2b_eof_tx.send(true);
        let _ = tokio::time::timeout(idle, b_write.shutdown()).await;
    };
    let b2a = async {
        copy_half_close(&mut b_read, &mut a_write, None, &mut a2b_eof_rx, idle).await;
        let _ = b2a_eof_tx.send(true);
        let _ = tokio::time::timeout(idle, a_write.shutdown()).await;
    };
    tokio::join!(a2b, b2a);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Instant;

    #[test]
    fn relay_buffer_grows_only_on_full_reads_and_is_bounded() {
        let mut buf = RelayBuffer::default();
        buf.consumed(500);
        assert_eq!(buf.bytes().len(), 8192);
        for size in [8192, 16384, 32768, 65536] {
            buf.consumed(size);
            assert_eq!(buf.bytes().len(), (size * 2).min(65536));
        }
    }

    #[tokio::test]
    async fn concurrent_relays_preserve_bytes_across_growth_and_eof() {
        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..32u8 {
            tasks.spawn(async move {
                let data: Vec<u8> = (0..262147usize).map(|n| i.wrapping_add(n as u8)).collect();
                let mut input = &data[..];
                let mut output = Vec::new();
                let count = AtomicU64::new(0);
                let (_tx, mut rx) = watch::channel(false);
                let copied = copy_with_counter_half_close(
                    &mut input,
                    &mut output,
                    &count,
                    &mut rx,
                    Duration::from_secs(1),
                )
                .await;
                assert_eq!(copied, data.len() as u64);
                assert_eq!(count.load(Ordering::Relaxed), copied);
                assert_eq!(data, output);
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
    }
    use tokio::io::duplex;

    #[tokio::test]
    async fn cancelling_splice_releases_both_sockets() {
        let (mut left, a) = duplex(16);
        let (mut right, b) = duplex(16);
        let relay = tokio::spawn(splice_half_close(a, b, Duration::from_secs(30)));
        left.write_all(b"x").await.unwrap();
        assert_eq!(right.read_u8().await.unwrap(), b'x');
        relay.abort();
        assert!(relay.await.unwrap_err().is_cancelled());
        tokio::time::timeout(Duration::from_millis(500), async {
            assert_eq!(left.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(right.read(&mut [0]).await.unwrap(), 0);
        })
        .await
        .expect("relay kept sockets after cancellation");
    }

    #[tokio::test]
    async fn blocked_write_starts_idle_timer_only_after_peer_eof() {
        let (mut src, mut reader) = duplex(64);
        let (mut writer, mut dst) = duplex(1);
        let (tx, mut rx) = watch::channel(false);
        let counter = Arc::new(AtomicU64::new(0));
        let bytes = counter.clone();
        src.write_all(b"abcdefgh").await.unwrap();
        let task = tokio::spawn(async move {
            copy_with_counter_half_close(
                &mut reader,
                &mut writer,
                &bytes,
                &mut rx,
                Duration::from_millis(80),
            )
            .await
        });
        assert_eq!(dst.read_u8().await.unwrap(), b'a');
        tokio::time::sleep(Duration::from_millis(130)).await;
        assert!(!task.is_finished());
        tx.send(true).unwrap();
        let total = tokio::time::timeout(Duration::from_millis(500), task)
            .await
            .expect("write stayed blocked after peer EOF")
            .unwrap();
        assert_eq!(total, 2);
        assert_eq!(counter.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn half_closed_write_with_regular_progress_preserves_all_bytes() {
        let (mut src, mut reader) = duplex(64);
        let (mut writer, mut dst) = duplex(1);
        let (_tx, mut rx) = watch::channel(true);
        src.write_all(b"abcdef").await.unwrap();
        drop(src);
        let task = tokio::spawn(async move {
            copy_with_counter_half_close(
                &mut reader,
                &mut writer,
                &AtomicU64::new(0),
                &mut rx,
                Duration::from_millis(120),
            )
            .await
        });
        for expected in b"abcdef" {
            tokio::time::sleep(Duration::from_millis(40)).await;
            assert_eq!(dst.read_u8().await.unwrap(), *expected);
        }
        assert_eq!(task.await.unwrap(), 6);
    }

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
