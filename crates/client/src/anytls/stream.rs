use super::MAX_IDLE_SESSIONS;
use super::session::{AnyTlsSession, StreamEvent, WriteCmd};
use bytes::Bytes;
use protocol::anytls::MAX_PSH_PAYLOAD;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

pub(super) struct StreamGuard {
    session: Arc<AnyTlsSession>,
    stream_id: u32,
    fin_sent: AtomicBool,
    return_to_pool: bool,
}

impl StreamGuard {
    pub(super) fn new(session: Arc<AnyTlsSession>, stream_id: u32, return_to_pool: bool) -> Self {
        Self {
            session,
            stream_id,
            fin_sent: AtomicBool::new(false),
            return_to_pool,
        }
    }

    fn send_fin_once(&self) {
        if self.fin_sent.swap(true, Ordering::AcqRel) {
            return;
        }
        // 只有这条流还登记着（没有被远端 `cmdFIN` 或慢流踢掉关掉，那两种会自己发 FIN），
        // 而且会话本身还活着（规范 v0.0.10）时，才发送 `cmdFIN`。在这里拿掉它，FIN 正好只发一次，
        // 可靠路径在写队列暂时满时也不会丢掉它。
        if self.session.streams.remove(&self.stream_id).is_some() {
            self.session.send_fin_reliably(self.stream_id);
        }
    }
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.send_fin_once();
        self.session.streams.remove(&self.stream_id);
        if self.return_to_pool
            && !self.session.is_closed()
            && let Some(pool) = &self.session.idle_pool
        {
            let evicted = {
                let mut guard = pool.lock().unwrap_or_else(|e| e.into_inner());
                if self.session.is_closed() {
                    return;
                }
                guard.insert(self.session.seq, (Instant::now(), self.session.clone()));
                let mut extra = Vec::new();
                while guard.len() > MAX_IDLE_SESSIONS {
                    if let Some((_, (_, oldest))) = guard.pop_first() {
                        extra.push(oldest);
                    }
                }
                extra
            };
            for sess in evicted {
                sess.close();
            }
        }
    }
}

type ReserveFuture = Pin<
    Box<
        dyn Future<
                Output = std::result::Result<
                    mpsc::OwnedPermit<WriteCmd>,
                    mpsc::error::SendError<()>,
                >,
            > + Send,
    >,
>;

pub struct AnyTlsSendHalf {
    guard: Arc<StreamGuard>,
    reserve_fut: Option<ReserveFuture>,
}

impl AnyTlsSendHalf {
    pub(super) fn new(guard: Arc<StreamGuard>) -> Self {
        Self {
            guard,
            reserve_fut: None,
        }
    }

    /// 已组帧的 UoT 包直接移入写队列。写任务按 MAX_PSH_PAYLOAD 切分。
    pub(super) async fn send_packet(&mut self, data: Bytes) -> io::Result<()> {
        let session = &self.guard.session;
        let stream_id = self.guard.stream_id;
        let permit = session
            .write_tx
            .reserve()
            .await
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        if session.is_closed() || !session.streams.contains_key(&stream_id) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        permit.send(WriteCmd::Data { stream_id, data });
        Ok(())
    }

    /// AnyTLS 没有半关闭命令（`cmdFIN` 会结束整条流），所以这里的半关闭故意是空操作；
    /// 两半都结束时由 `StreamGuard::drop` 发出 `cmdFIN`。
    pub fn finish(&mut self) {}
}

impl AsyncWrite for AnyTlsSendHalf {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.guard.session.is_closed()
            || !self
                .guard
                .session
                .streams
                .contains_key(&self.guard.stream_id)
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls stream closed",
            )));
        }

        let n = buf.len().min(MAX_PSH_PAYLOAD);
        if self.reserve_fut.is_none() {
            match self.guard.session.write_tx.clone().try_reserve_owned() {
                Ok(permit) => {
                    permit.send(WriteCmd::Data {
                        stream_id: self.guard.stream_id,
                        data: Bytes::copy_from_slice(&buf[..n]),
                    });
                    return Poll::Ready(Ok(n));
                }
                Err(TrySendError::Full(_)) => {
                    let tx = self.guard.session.write_tx.clone();
                    self.reserve_fut = Some(Box::pin(async move { tx.reserve_owned().await }));
                }
                Err(TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "anytls writer closed",
                    )));
                }
            }
        }

        let fut = self.reserve_fut.as_mut().expect("reserve_fut present");
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(permit)) => {
                self.reserve_fut = None;
                permit.send(WriteCmd::Data {
                    stream_id: self.guard.stream_id,
                    data: Bytes::copy_from_slice(&buf[..n]),
                });
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(_)) => {
                self.reserve_fut = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "anytls writer closed",
                )))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.finish();
        Poll::Ready(Ok(()))
    }
}

pub struct AnyTlsRecvHalf {
    _guard: Arc<StreamGuard>,
    rx: mpsc::Receiver<StreamEvent>,
    pending: Bytes,
    eof: bool,
    dial_failed: bool,
}

impl AnyTlsRecvHalf {
    pub(super) fn new(guard: Arc<StreamGuard>, rx: mpsc::Receiver<StreamEvent>) -> Self {
        Self {
            _guard: guard,
            rx,
            pending: Bytes::new(),
            eof: false,
            dial_failed: false,
        }
    }

    pub(crate) fn dial_failed(&self) -> bool {
        self.dial_failed
    }
}

impl AsyncRead for AnyTlsRecvHalf {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.pending.is_empty() {
            let take = self.pending.len().min(buf.remaining());
            buf.put_slice(&self.pending.split_to(take));
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        loop {
            match self.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(StreamEvent::SynAckOk)) => continue,
                Poll::Ready(Some(StreamEvent::SynAckErr(msg))) => {
                    self.eof = true;
                    self.dial_failed = true;
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionRefused, msg)));
                }
                Poll::Ready(Some(StreamEvent::Eof)) | Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(StreamEvent::Data(mut data))) => {
                    if data.is_empty() {
                        continue;
                    }
                    let take = data.len().min(buf.remaining());
                    buf.put_slice(&data.split_to(take));
                    if !data.is_empty() {
                        self.pending = data;
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}
