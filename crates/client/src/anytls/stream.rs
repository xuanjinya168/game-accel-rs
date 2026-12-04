use super::MAX_IDLE_SESSIONS;
use super::session::{AnyTlsSession, StreamEvent, WriteCmd};
use bytes::Bytes;
use protocol::anytls::{CMD_FIN, MAX_PSH_PAYLOAD};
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
        // Only send `cmdFIN` if the stream is still registered (not already closed by remote `cmdFIN`)
        // and the session itself is still alive (spec v0.0.10).
        if !self.session.is_closed() && self.session.streams.contains_key(&self.stream_id) {
            let _ = self.session.write_tx.try_send(WriteCmd::Control {
                cmd: CMD_FIN,
                stream_id: self.stream_id,
                data: Vec::new(),
                set_buffering: None,
            });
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
                let mut guard = pool.lock().unwrap();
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

    /// AnyTLS has no half-close command (`cmdFIN` terminates the entire stream), so half-close
    /// is intentionally a no-op here; `StreamGuard::drop` emits `cmdFIN` once both halves end.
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
