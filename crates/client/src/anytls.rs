//! Native AnyTLS v2 client transport: TLS session pool, dynamic padding shaper,
//! multiplexed logical streams (`cmdSYN`/`cmdSYNACK`/`cmdPSH`/`cmdFIN`), heartbeat RTT
//! monitoring, and sing-box UDP-over-TCP v2 (UoT v2) per-flow UDP tunneling.

use crate::AbortOnDrop;
use crate::error::ConnectError;
use crate::quic::{build_rustls_client_config, resolve_server_addr};
use crate::relay::UdpDispatchMap;
use anyhow::{Context, Result, bail};
use bytes::{Bytes, BytesMut};
use dashmap::DashMap;
use protocol::anytls::{
    CMD_ALERT, CMD_FIN, CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_PSH, CMD_SERVER_SETTINGS,
    CMD_SETTINGS, CMD_SYN, CMD_SYNACK, CMD_UPDATE_PADDING_SCHEME, CMD_WASTE, MAX_PSH_PAYLOAD,
    PROTOCOL_VERSION, PaddingFactory, PaddingShaper, UOT_V2_MAGIC_HOST, UotRequest,
    decode_string_map, encode_auth_header, encode_frame, encode_string_map, encode_uot_packet,
    read_frame, read_uot_packet,
};
use protocol::frame::{TargetAddr, UdpFrame};
use rustls::pki_types::ServerName;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};

const CLIENT_IDENT: &str = concat!("game-accel-rs/", env!("CARGO_PKG_VERSION"));
const IDLE_CHECK_INTERVAL: Duration = Duration::from_secs(30);
const IDLE_SESSION_TIMEOUT: Duration = Duration::from_secs(60);
const MIN_IDLE_SESSION: usize = 1;
const MAX_IDLE_SESSIONS: usize = 16;
const SYNACK_WATCH_TIMEOUT: Duration = Duration::from_secs(3);
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(5);
const UOT_FLOW_SAFETY_IDLE_TIMEOUT: Duration = Duration::from_secs(200);
const STREAM_RX_QUEUE: usize = 128;
const SESSION_TX_QUEUE: usize = 256;

fn configure_tcp_keepalive(tcp: &TcpStream) {
    let sock = socket2::SockRef::from(tcp);
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    let _ = sock.set_tcp_keepalive(&ka);
}

#[derive(Debug)]
enum WriteCmd {
    Control {
        cmd: u8,
        stream_id: u32,
        data: Vec<u8>,
        set_buffering: Option<bool>,
    },
    Data {
        stream_id: u32,
        data: Bytes,
    },
    Close,
}

#[derive(Debug)]
enum StreamEvent {
    Data(Bytes),
    SynAckOk,
    SynAckErr(String),
    Eof,
}

struct StreamSlot {
    tx: mpsc::Sender<StreamEvent>,
    synack_notify: Mutex<Option<oneshot::Sender<()>>>,
}

type IdlePool = Arc<Mutex<BTreeMap<u64, (Instant, Arc<AnyTlsSession>)>>>;
type AllSessions = Arc<Mutex<HashMap<u64, Weak<AnyTlsSession>>>>;

pub(crate) struct AnyTlsSession {
    seq: u64,
    write_tx: mpsc::Sender<WriteCmd>,
    streams: DashMap<u32, Arc<StreamSlot>>,
    next_stream_id: AtomicU32,
    peer_version: AtomicU8,
    closed: AtomicBool,
    closed_tx: watch::Sender<bool>,
    closed_rx: watch::Receiver<bool>,
    heart_waiters: DashMap<u32, oneshot::Sender<Instant>>,
    next_heart_id: AtomicU32,
    server_settings_rx: watch::Receiver<Option<u8>>,
    alert_msg: Mutex<Option<String>>,
    /// Set to `true` once we receive any valid AnyTLS v2 server frame (`cmdServerSettings` or `cmdHeartResponse`).
    verified_peer: AtomicBool,
    idle_pool: Option<IdlePool>,
    all_sessions: Option<AllSessions>,
}

impl AnyTlsSession {
    #[allow(clippy::too_many_arguments)]
    async fn dial(
        seq: u64,
        server_addr: SocketAddr,
        server_name: ServerName<'static>,
        token: &str,
        tls_config: Arc<rustls::ClientConfig>,
        padding: Arc<RwLock<PaddingFactory>>,
        start_buffering: bool,
        idle_pool: Option<IdlePool>,
        all_sessions: Option<AllSessions>,
    ) -> Result<Arc<Self>> {
        let tcp = TcpStream::connect(server_addr)
            .await
            .with_context(|| format!("TCP 连接 {server_addr} 失败"))?;
        let _ = tcp.set_nodelay(true);
        configure_tcp_keepalive(&tcp);

        let connector = TlsConnector::from(tls_config);
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .context("AnyTLS TLS 握手失败")?;

        let (pad0_len, pad_md5) = {
            let pf = padding.read().expect("padding read lock");
            (pf.padding0_len(), pf.md5.clone())
        };
        let auth_hdr = encode_auth_header(token, pad0_len);
        tls.write_all(&auth_hdr)
            .await
            .context("发送 AnyTLS 认证头失败")?;
        tls.flush().await.context("刷新 AnyTLS 认证头失败")?;

        let (tls_read, mut tls_write) = tokio::io::split(tls);
        let (write_tx, mut write_rx) = mpsc::channel::<WriteCmd>(SESSION_TX_QUEUE);
        let (closed_tx, closed_rx) = watch::channel(false);
        let (server_settings_tx, server_settings_rx) = watch::channel(None);

        let session = Arc::new(Self {
            seq,
            write_tx,
            streams: DashMap::new(),
            next_stream_id: AtomicU32::new(0),
            peer_version: AtomicU8::new(1),
            closed: AtomicBool::new(false),
            closed_tx,
            closed_rx,
            heart_waiters: DashMap::new(),
            next_heart_id: AtomicU32::new(1),
            server_settings_rx,
            alert_msg: Mutex::new(None),
            verified_peer: AtomicBool::new(false),
            idle_pool,
            all_sessions,
        });

        // Writer task owns TLS write half + stateful PaddingShaper.
        // Watches `closed_rx` both while idle AND while blocked in a socket write, so
        // `session.close()` always ends this task (and frees the OS socket) even if `write_tx`
        // was full when `close()` ran and its `WriteCmd::Close` could not be enqueued.
        let writer_sess = session.clone();
        let writer_padding = padding.clone();
        let mut writer_closed = session.closed_rx.clone();
        tokio::spawn(async move {
            let mut shaper = PaddingShaper::new(true);
            shaper.set_buffering(start_buffering);
            loop {
                if *writer_closed.borrow() {
                    break;
                }
                let cmd = tokio::select! {
                    biased;
                    _ = writer_closed.changed() => break,
                    c = write_rx.recv() => match c {
                        Some(cmd) => cmd,
                        None => break,
                    }
                };
                let wire = match cmd {
                    WriteCmd::Control {
                        cmd,
                        stream_id,
                        data,
                        set_buffering,
                    } => {
                        if let Some(b) = set_buffering {
                            shaper.set_buffering(b);
                        }
                        match encode_frame(cmd, stream_id, &data) {
                            Ok(bytes) => bytes,
                            Err(e) => {
                                warn!("anytls encode control frame failed: {e:#}");
                                continue;
                            }
                        }
                    }
                    WriteCmd::Data { stream_id, data } => {
                        let mut combined = Vec::with_capacity(data.len() + 32);
                        for chunk in data.chunks(MAX_PSH_PAYLOAD) {
                            if let Ok(frame) = encode_frame(CMD_PSH, stream_id, chunk) {
                                combined.extend_from_slice(&frame);
                            }
                        }
                        combined
                    }
                    WriteCmd::Close => {
                        break;
                    }
                };

                let records = {
                    let pf = writer_padding.read().expect("padding read lock");
                    shaper.shape_write(&wire, &pf)
                };
                let write_res = tokio::select! {
                    biased;
                    _ = writer_closed.changed() => None,
                    r = async {
                        for rec in &records {
                            tls_write.write_all(rec).await?;
                            tls_write.flush().await?;
                        }
                        Ok::<(), io::Error>(())
                    } => Some(r),
                };
                match write_res {
                    None => break,
                    Some(Ok(())) => {}
                    Some(Err(e)) => {
                        debug!("anytls writer failed on session {}: {e}", writer_sess.seq);
                        writer_sess.close();
                        return;
                    }
                }
            }
            let _ = tokio::time::timeout(Duration::from_millis(200), tls_write.shutdown()).await;
            writer_sess.close();
        });

        // Reader task owns TLS read half and dispatches inbound AnyTLS frames.
        // Selects on `closed_rx` so `session.close()` drops `tls_read` immediately instead of
        // leaking a zombie Established TCP socket when the remote FIN was lost at a NAT.
        let reader_sess = session.clone();
        let reader_padding = padding.clone();
        let mut reader_closed = session.closed_rx.clone();
        tokio::spawn(async move {
            let mut tls_read = tls_read;
            loop {
                if *reader_closed.borrow() {
                    break;
                }
                let frame_res = tokio::select! {
                    biased;
                    _ = reader_closed.changed() => {
                        if *reader_closed.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = read_frame(&mut tls_read) => res,
                };
                let (hdr, payload) = match frame_res {
                    Ok(frame) => frame,
                    Err(e) => {
                        debug!("anytls session {} read ended: {e}", reader_sess.seq);
                        break;
                    }
                };
                match hdr.cmd {
                    CMD_PSH => {
                        if !payload.is_empty()
                            && let Some(slot) =
                                reader_sess.streams.get(&hdr.stream_id).map(|e| e.clone())
                        {
                            let _ = slot.tx.send(StreamEvent::Data(payload)).await;
                        }
                    }
                    CMD_SYNACK => {
                        if let Some(slot) =
                            reader_sess.streams.get(&hdr.stream_id).map(|e| e.clone())
                        {
                            if let Some(notify) = slot.synack_notify.lock().unwrap().take() {
                                let _ = notify.send(());
                            }
                            if payload.is_empty() {
                                let _ = slot.tx.send(StreamEvent::SynAckOk).await;
                            } else {
                                let msg = String::from_utf8_lossy(&payload).into_owned();
                                reader_sess.streams.remove(&hdr.stream_id);
                                let _ = slot.tx.send(StreamEvent::SynAckErr(msg)).await;
                            }
                        }
                    }
                    CMD_FIN => {
                        if let Some((_, slot)) = reader_sess.streams.remove(&hdr.stream_id) {
                            let _ = slot.tx.send(StreamEvent::Eof).await;
                        }
                    }
                    CMD_WASTE => {}
                    CMD_SERVER_SETTINGS => {
                        reader_sess.verified_peer.store(true, Ordering::Relaxed);
                        let map = decode_string_map(&payload);
                        if let Some(v) = map.get("v").and_then(|s| s.parse::<u8>().ok()) {
                            reader_sess.peer_version.store(v, Ordering::Relaxed);
                            let _ = server_settings_tx.send(Some(v));
                        }
                    }
                    CMD_UPDATE_PADDING_SCHEME => {
                        if let Some(updated) = PaddingFactory::parse(&payload) {
                            info!(
                                "AnyTLS 服务端下发新填充策略 (stop={}, md5={})",
                                updated.stop, updated.md5
                            );
                            *reader_padding.write().expect("padding write lock") = updated;
                        }
                    }
                    CMD_ALERT => {
                        let msg = String::from_utf8_lossy(&payload).into_owned();
                        warn!("AnyTLS server alert: {msg}");
                        *reader_sess.alert_msg.lock().unwrap() = Some(msg);
                        break;
                    }
                    CMD_HEART_REQUEST => {
                        let _ = reader_sess.write_tx.try_send(WriteCmd::Control {
                            cmd: CMD_HEART_RESPONSE,
                            stream_id: hdr.stream_id,
                            data: Vec::new(),
                            set_buffering: None,
                        });
                    }
                    CMD_HEART_RESPONSE => {
                        reader_sess.verified_peer.store(true, Ordering::Relaxed);
                        if let Some((_, tx)) = reader_sess.heart_waiters.remove(&hdr.stream_id) {
                            let _ = tx.send(Instant::now());
                        }
                    }
                    other => {
                        // Before receiving any valid AnyTLS frame, an unknown command byte
                        // (e.g. `'H'` from an HTTP fallback response on bad token) means the peer
                        // rejected our auth and fell back to HTTP.
                        if !reader_sess.verified_peer.load(Ordering::Relaxed) {
                            debug!(
                                "anytls session {} received unexpected pre-auth byte 0x{other:02x}",
                                reader_sess.seq
                            );
                            break;
                        }
                    }
                }
            }
            reader_sess.close();
        });

        // Protocol requirement: every new client session MUST send `cmdSettings` first.
        let settings_payload = encode_string_map(&[
            ("v", &PROTOCOL_VERSION.to_string()),
            ("client", CLIENT_IDENT),
            ("padding-md5", &pad_md5),
        ]);
        session
            .write_tx
            .send(WriteCmd::Control {
                cmd: CMD_SETTINGS,
                stream_id: 0,
                data: settings_payload,
                set_buffering: Some(start_buffering),
            })
            .await
            .map_err(|_| anyhow::anyhow!("发送 AnyTLS cmdSettings 失败"))?;

        Ok(session)
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(crate) fn peer_version(&self) -> u8 {
        self.peer_version.load(Ordering::Relaxed)
    }

    pub(crate) fn closed_rx(&self) -> watch::Receiver<bool> {
        self.closed_rx.clone()
    }

    pub(crate) fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let _ = self.closed_tx.send(true);
        let _ = self.write_tx.try_send(WriteCmd::Close);

        // Unblock any active streams & heartbeat waiters.
        let sids: Vec<u32> = self.streams.iter().map(|e| *e.key()).collect();
        for sid in sids {
            self.streams.remove(&sid);
        }
        let hids: Vec<u32> = self.heart_waiters.iter().map(|e| *e.key()).collect();
        for hid in hids {
            self.heart_waiters.remove(&hid);
        }

        if let Some(pool) = &self.idle_pool {
            pool.lock().unwrap().remove(&self.seq);
        }
        if let Some(all) = &self.all_sessions {
            all.lock().unwrap().remove(&self.seq);
        }
    }

    /// Send an AnyTLS v2 `cmdHeartRequest` and measure round-trip latency.
    pub(crate) async fn ping_rtt(&self, timeout: Duration) -> Result<u64> {
        if self.is_closed() {
            bail!("AnyTLS 会话已关闭");
        }
        let hid = self.next_heart_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.heart_waiters.insert(hid, tx);

        let started = Instant::now();
        if self
            .write_tx
            .send(WriteCmd::Control {
                cmd: CMD_HEART_REQUEST,
                stream_id: hid,
                data: Vec::new(),
                set_buffering: Some(false),
            })
            .await
            .is_err()
        {
            self.heart_waiters.remove(&hid);
            bail!("发送 AnyTLS 心跳失败");
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(done_at)) => Ok(done_at.saturating_duration_since(started).as_millis() as u64),
            Ok(Err(_)) => {
                self.heart_waiters.remove(&hid);
                if let Some(msg) = self.alert_msg.lock().unwrap().clone() {
                    return Err(ConnectError::AuthRejected {
                        detail: format!("服务端拒绝连接: {msg}"),
                    }
                    .into());
                }
                if !self.verified_peer.load(Ordering::Relaxed) {
                    return Err(ConnectError::AuthRejected {
                        detail: "AnyTLS 鉴权失败（密钥不正确或被服务端拒绝）".to_string(),
                    }
                    .into());
                }
                bail!("AnyTLS 连接在心跳期间断开")
            }
            Err(_) => {
                self.heart_waiters.remove(&hid);
                bail!("AnyTLS 心跳超时")
            }
        }
    }

    /// Wait briefly for initial `cmdServerSettings` + `cmdHeartResponse` to verify auth & RTT.
    async fn verify_v2_and_measure_rtt(&self, timeout: Duration) -> Result<u64> {
        let rtt = self.ping_rtt(timeout).await?;
        let mut rx = self.server_settings_rx.clone();
        if rx.borrow().is_none() {
            let _ = tokio::time::timeout(Duration::from_millis(200), rx.changed()).await;
        }
        Ok(rtt)
    }

    /// Open a new logical stream on this session, sending `cmdSYN` + `cmdPSH(SocksAddr)` and
    /// flushing pkt 1 when this is a freshly buffered session.
    pub(crate) async fn open_stream(
        self: &Arc<Self>,
        target: &TargetAddr,
        return_to_pool: bool,
    ) -> Result<(AnyTlsSendHalf, AnyTlsRecvHalf)> {
        if self.is_closed() {
            bail!("AnyTLS 会话已关闭");
        }
        let sid = self.next_stream_id.fetch_add(1, Ordering::Relaxed) + 1;
        let (ev_tx, ev_rx) = mpsc::channel(STREAM_RX_QUEUE);

        // On reused v2 sessions (`sid >= 2`), watch for `cmdSYNACK` within 3s so half-open
        // black-holed TCP sessions are evicted quickly (matches `anytls-go`).
        let synack_tx = if sid >= 2 && self.peer_version() >= 2 {
            let (tx, rx) = oneshot::channel();
            let sess = self.clone();
            tokio::spawn(async move {
                if tokio::time::timeout(SYNACK_WATCH_TIMEOUT, rx)
                    .await
                    .is_err()
                {
                    debug!("anytls session {} synack timeout on stream {}", sess.seq, sid);
                    sess.close();
                }
            });
            Some(tx)
        } else {
            None
        };

        self.streams.insert(
            sid,
            Arc::new(StreamSlot {
                tx: ev_tx,
                synack_notify: Mutex::new(synack_tx),
            }),
        );

        let mut addr_buf = BytesMut::with_capacity(64);
        target.encode_into(&mut addr_buf)?;

        // Coalesce `cmdSYN` with `cmdSettings` (if buffering) and flush together with `SocksAddr`.
        if self
            .write_tx
            .send(WriteCmd::Control {
                cmd: CMD_SYN,
                stream_id: sid,
                data: Vec::new(),
                set_buffering: None,
            })
            .await
            .is_err()
        {
            self.streams.remove(&sid);
            bail!("发送 AnyTLS cmdSYN 失败");
        }

        if self
            .write_tx
            .send(WriteCmd::Control {
                cmd: CMD_PSH,
                stream_id: sid,
                data: addr_buf.to_vec(),
                set_buffering: Some(false),
            })
            .await
            .is_err()
        {
            self.streams.remove(&sid);
            bail!("发送 AnyTLS 目标地址失败");
        }

        let guard = Arc::new(StreamGuard {
            session: self.clone(),
            stream_id: sid,
            fin_sent: AtomicBool::new(false),
            return_to_pool,
        });

        let send = AnyTlsSendHalf {
            guard: guard.clone(),
            reserve_fut: None,
        };
        let recv = AnyTlsRecvHalf {
            _guard: guard,
            rx: ev_rx,
            pending: Bytes::new(),
            eof: false,
            dial_failed: false,
        };
        Ok((send, recv))
    }
}

struct StreamGuard {
    session: Arc<AnyTlsSession>,
    stream_id: u32,
    fin_sent: AtomicBool,
    return_to_pool: bool,
}

impl StreamGuard {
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

type ReserveFuture =
    Pin<Box<dyn Future<Output = std::result::Result<mpsc::OwnedPermit<WriteCmd>, mpsc::error::SendError<()>>> + Send>>;

pub struct AnyTlsSendHalf {
    guard: Arc<StreamGuard>,
    reserve_fut: Option<ReserveFuture>,
}

impl AnyTlsSendHalf {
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
            || !self.guard.session.streams.contains_key(&self.guard.stream_id)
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
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        msg,
                    )));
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

/// Pooled AnyTLS v2 client transport for a single node (TCP streams + UoT v2 UDP flows).
pub(crate) struct AnyTlsClient {
    server_addr: SocketAddr,
    server_name: ServerName<'static>,
    token: String,
    tls_config: Arc<rustls::ClientConfig>,
    padding: Arc<RwLock<PaddingFactory>>,
    session_counter: AtomicU64,
    idle_pool: IdlePool,
    all_sessions: AllSessions,
    control_session: Arc<AnyTlsSession>,
    /// Shared multiplexed TLS session carrying all UoT v2 UDP/DNS logical streams
    /// (`stream_id` per flow), avoiding per-DNS TCP+TLS handshakes and connection bursts.
    uot_session: Mutex<Option<Arc<AnyTlsSession>>>,
    uot_dial_lock: tokio::sync::Mutex<()>,
    rtt_ms: AtomicU64,
    closed: AtomicBool,
    udp_flow_gen: AtomicU64,
    udp_flows: DashMap<u16, (u64, mpsc::Sender<(TargetAddr, Bytes)>)>,
    _cleanup_task: AbortOnDrop,
}

impl AnyTlsClient {
    /// Dial the initial control TLS session, authenticate, verify AnyTLS v2 handshake,
    /// measure initial RTT, and start the idle-session pool reaper.
    pub(crate) async fn connect(
        server_addr: SocketAddr,
        server_name_raw: &str,
        token: &str,
        insecure: bool,
    ) -> Result<(Arc<Self>, u64)> {
        let server_name = parse_server_name(server_name_raw, server_addr)?;
        let tls_config = Arc::new(build_rustls_client_config(insecure, None));
        let padding = Arc::new(RwLock::new(PaddingFactory::default_scheme()));
        let idle_pool: IdlePool = Arc::new(Mutex::new(BTreeMap::new()));
        let all_sessions: AllSessions = Arc::new(Mutex::new(HashMap::new()));

        let control = AnyTlsSession::dial(
            1,
            server_addr,
            server_name.clone(),
            token,
            tls_config.clone(),
            padding.clone(),
            false,
            None,
            Some(all_sessions.clone()),
        )
        .await?;
        all_sessions
            .lock()
            .unwrap()
            .insert(1, Arc::downgrade(&control));

        let initial_rtt = match control.verify_v2_and_measure_rtt(HEARTBEAT_TIMEOUT).await {
            Ok(rtt) => rtt,
            Err(e) => {
                control.close();
                return Err(e);
            }
        };

        let pool_for_reaper = idle_pool.clone();
        let cleanup_task = AbortOnDrop(tokio::spawn(async move {
            let mut tick = tokio::time::interval(IDLE_CHECK_INTERVAL);
            loop {
                tick.tick().await;
                let cutoff = Instant::now() - IDLE_SESSION_TIMEOUT;
                let to_close: Vec<Arc<AnyTlsSession>> = {
                    let mut guard = pool_for_reaper.lock().unwrap();
                    let mut keep = 0usize;
                    let mut evict_keys = Vec::new();
                    let mut evict_sessions = Vec::new();
                    // Iterate newest -> oldest so the newest `MIN_IDLE_SESSION` stay warm.
                    for (&seq, (idle_since, sess)) in guard.iter().rev() {
                        if sess.is_closed() {
                            evict_keys.push(seq);
                            continue;
                        }
                        if *idle_since >= cutoff || keep < MIN_IDLE_SESSION {
                            keep += 1;
                        } else {
                            evict_keys.push(seq);
                            evict_sessions.push(sess.clone());
                        }
                    }
                    for k in evict_keys {
                        guard.remove(&k);
                    }
                    evict_sessions
                };
                for sess in to_close {
                    sess.close();
                }
            }
        }));

        let client = Arc::new(Self {
            server_addr,
            server_name,
            token: token.to_string(),
            tls_config,
            padding,
            session_counter: AtomicU64::new(1),
            idle_pool,
            all_sessions,
            control_session: control,
            uot_session: Mutex::new(None),
            uot_dial_lock: tokio::sync::Mutex::new(()),
            rtt_ms: AtomicU64::new(initial_rtt),
            closed: AtomicBool::new(false),
            udp_flow_gen: AtomicU64::new(1),
            udp_flows: DashMap::new(),
            _cleanup_task: cleanup_task,
        });

        Ok((client, initial_rtt))
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.control_session.is_closed()
    }

    pub(crate) fn closed_rx(&self) -> watch::Receiver<bool> {
        self.control_session.closed_rx()
    }

    pub(crate) fn rtt_ms(&self) -> u64 {
        self.rtt_ms.load(Ordering::Relaxed)
    }

    /// Ping the persistent control session to refresh live RTT and detect dead paths.
    pub(crate) async fn refresh_rtt(&self) -> Option<u64> {
        match self.control_session.ping_rtt(HEARTBEAT_TIMEOUT).await {
            Ok(rtt) => {
                self.rtt_ms.store(rtt, Ordering::Relaxed);
                Some(rtt)
            }
            Err(e) => {
                debug!("anytls heartbeat failed: {e:#}");
                self.control_session.close();
                None
            }
        }
    }

    pub(crate) fn close_all(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.udp_flows.clear();
        if let Some(uot) = self.uot_session.lock().unwrap().take() {
            uot.close();
        }
        self.control_session.close();
        let sessions: Vec<Arc<AnyTlsSession>> = {
            let mut all = self.all_sessions.lock().unwrap();
            let list = all.values().filter_map(Weak::upgrade).collect();
            all.clear();
            list
        };
        self.idle_pool.lock().unwrap().clear();
        for s in sessions {
            s.close();
        }
    }

    fn pop_idle_session(&self) -> Option<Arc<AnyTlsSession>> {
        let mut pool = self.idle_pool.lock().unwrap();
        while let Some((_, (_, sess))) = pool.pop_last() {
            if !sess.is_closed() {
                return Some(sess);
            }
        }
        None
    }

    async fn dial_pooled_session(&self) -> Result<Arc<AnyTlsSession>> {
        let seq = self.session_counter.fetch_add(1, Ordering::Relaxed) + 1;
        let sess = AnyTlsSession::dial(
            seq,
            self.server_addr,
            self.server_name.clone(),
            &self.token,
            self.tls_config.clone(),
            self.padding.clone(),
            true,
            Some(self.idle_pool.clone()),
            Some(self.all_sessions.clone()),
        )
        .await?;
        self.all_sessions
            .lock()
            .unwrap()
            .insert(seq, Arc::downgrade(&sess));
        Ok(sess)
    }

    /// Open a proxied TCP (or UoT) logical stream using the AnyTLS session pool
    /// (reusing the newest idle TLS session when available, with 1 transparent fresh-dial retry).
    pub(crate) async fn open_stream(
        &self,
        target: &TargetAddr,
    ) -> Result<(AnyTlsSendHalf, AnyTlsRecvHalf)> {
        if self.is_closed() {
            bail!("AnyTLS 客户端已关闭");
        }
        if let Some(reused) = self.pop_idle_session() {
            match reused.open_stream(target, true).await {
                Ok(pair) => return Ok(pair),
                Err(_) => reused.close(),
            }
        }
        let fresh = self.dial_pooled_session().await?;
        fresh.open_stream(target, true).await
    }

    /// Open a multiplexed UoT v2 logical stream over the shared UoT TLS session (1-RTT,
    /// zero per-query TCP+TLS handshake overhead; auto-redials transparently if closed).
    async fn open_uot_stream(
        &self,
        target: &TargetAddr,
    ) -> Result<(AnyTlsSendHalf, AnyTlsRecvHalf)> {
        if self.is_closed() {
            bail!("AnyTLS 客户端已关闭");
        }
        let existing = {
            let guard = self.uot_session.lock().unwrap();
            guard.as_ref().filter(|s| !s.is_closed()).cloned()
        };
        if let Some(sess) = existing {
            match sess.open_stream(target, false).await {
                Ok(pair) => return Ok(pair),
                Err(_) => sess.close(),
            }
        }

        let _dial_guard = self.uot_dial_lock.lock().await;
        if self.is_closed() {
            bail!("AnyTLS 客户端已关闭");
        }
        let recheck = {
            let guard = self.uot_session.lock().unwrap();
            guard.as_ref().filter(|s| !s.is_closed()).cloned()
        };
        let sess = if let Some(s) = recheck {
            s
        } else {
            let seq = self.session_counter.fetch_add(1, Ordering::Relaxed) + 1;
            let fresh = AnyTlsSession::dial(
                seq,
                self.server_addr,
                self.server_name.clone(),
                &self.token,
                self.tls_config.clone(),
                self.padding.clone(),
                false,
                None,
                Some(self.all_sessions.clone()),
            )
            .await?;
            self.all_sessions
                .lock()
                .unwrap()
                .insert(seq, Arc::downgrade(&fresh));
            *self.uot_session.lock().unwrap() = Some(fresh.clone());
            fresh
        };
        sess.open_stream(target, false).await
    }

    /// Non-blocking UDP send over sing-box UoT v2 (one dedicated Full-Cone UoT stream per `flow_id`).
    pub(crate) fn send_udp(
        self: &Arc<Self>,
        flow_id: u16,
        dst: TargetAddr,
        payload: Bytes,
        udp_dispatch: &UdpDispatchMap,
    ) -> bool {
        if self.is_closed() {
            return false;
        }
        if let Some(entry) = self.udp_flows.get(&flow_id).map(|e| (e.0, e.1.clone())) {
            match entry.1.try_send((dst.clone(), payload.clone())) {
                Ok(()) | Err(TrySendError::Full(_)) => return true,
                Err(TrySendError::Closed(_)) => {
                    self.udp_flows
                        .remove_if(&flow_id, |_, (gen_id, _)| *gen_id == entry.0);
                }
            }
        }

        let flow_gen = self.udp_flow_gen.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel::<(TargetAddr, Bytes)>(256);
        let _ = tx.try_send((dst, payload));
        // IMPORTANT: keep the ONLY `mpsc::Sender` inside `self.udp_flows` (never pass a
        // clone into `run_uot_flow`) so `release_udp_flow` closes `rx` immediately!
        self.udp_flows.insert(flow_id, (flow_gen, tx));

        let client = self.clone();
        let dispatch = udp_dispatch.clone();
        tokio::spawn(async move {
            run_uot_flow(client, flow_id, flow_gen, rx, dispatch).await;
        });
        true
    }

    pub(crate) fn release_udp_flow(&self, flow_id: u16) {
        self.udp_flows.remove(&flow_id);
    }
}

async fn run_uot_flow(
    client: Arc<AnyTlsClient>,
    flow_id: u16,
    flow_gen: u64,
    mut rx: mpsc::Receiver<(TargetAddr, Bytes)>,
    dispatch: UdpDispatchMap,
) {
    let magic = TargetAddr::Domain(UOT_V2_MAGIC_HOST.to_string(), 0);
    let Ok((mut send, mut recv)) = client.open_uot_stream(&magic).await else {
        remove_udp_flow_if_same(&client, flow_id, flow_gen);
        return;
    };

    let zero_addr = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
    let req = UotRequest {
        is_connect: false,
        destination: zero_addr.clone(),
    };
    if req.write_to(&mut send).await.is_err() {
        remove_udp_flow_if_same(&client, flow_id, flow_gen);
        return;
    }

    let mut rx_task = tokio::spawn(async move {
        while let Ok((addr, payload)) = read_uot_packet(&mut recv, false, &zero_addr).await {
            if let Some(flow_tx) = dispatch.get(&flow_id) {
                let _ = flow_tx.try_send(UdpFrame {
                    flow_id,
                    seq: 0,
                    flags: 0,
                    addr,
                    payload,
                });
            } else {
                break;
            }
        }
    });

    loop {
        tokio::select! {
            biased;
            _ = &mut rx_task => break,
            pkt_res = tokio::time::timeout(UOT_FLOW_SAFETY_IDLE_TIMEOUT, rx.recv()) => {
                match pkt_res {
                    Ok(Some((dst, payload))) => {
                        let Ok(pkt) = encode_uot_packet(false, &dst, &payload) else {
                            continue;
                        };
                        if send.write_all(&pkt).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }
        }
    }
    send.finish();
    rx_task.abort();
    remove_udp_flow_if_same(&client, flow_id, flow_gen);
}

fn remove_udp_flow_if_same(client: &AnyTlsClient, flow_id: u16, flow_gen: u64) {
    client
        .udp_flows
        .remove_if(&flow_id, |_, (cur_gen, _)| *cur_gen == flow_gen);
}

pub(crate) fn parse_server_name(raw: &str, fallback_addr: SocketAddr) -> Result<ServerName<'static>> {
    let s = raw.trim().trim_matches(['[', ']']);
    if !s.is_empty()
        && let Ok(name) = ServerName::try_from(s.to_string())
    {
        return Ok(name);
    }
    Ok(ServerName::from(fallback_addr.ip()))
}

/// Probe an AnyTLS node with a real TCP + TLS + auth + v2 heartbeat round-trip (4s timeout).
pub(crate) async fn probe_anytls_rtt(
    server: &str,
    server_name: &str,
    token: &str,
    insecure: bool,
) -> Result<u64> {
    let fut = async {
        let server_addr = resolve_server_addr(server).await?;
        let sni = parse_server_name(server_name, server_addr)?;
        let tls_config = Arc::new(build_rustls_client_config(insecure, None));
        let padding = Arc::new(RwLock::new(PaddingFactory::default_scheme()));
        let sess = AnyTlsSession::dial(
            1,
            server_addr,
            sni,
            token,
            tls_config,
            padding,
            false,
            None,
            None,
        )
        .await?;
        let rtt = sess.verify_v2_and_measure_rtt(Duration::from_secs(3)).await;
        sess.close();
        rtt
    };
    tokio::time::timeout(Duration::from_secs(4), fut)
        .await
        .context("测速超时 (>4s)")?
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::AsyncReadExt;
    use tokio_rustls::TlsAcceptor;

    /// `close()` must end the writer task and release the OS socket even when the write queue
    /// is full (so `WriteCmd::Close` cannot be enqueued) and the writer is blocked on a peer
    /// that stopped reading.
    #[tokio::test]
    async fn close_releases_socket_even_when_write_queue_is_full() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
        let srv_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (resume_tx, resume_rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            // Stop reading until told to, so the client's socket buffers and queue fill up.
            let _ = resume_rx.await;
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match tls.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
            }
        });

        let sess = AnyTlsSession::dial(
            1,
            addr,
            ServerName::try_from("localhost").unwrap(),
            "pw",
            Arc::new(build_rustls_client_config(true, None)),
            Arc::new(RwLock::new(PaddingFactory::default_scheme())),
            false,
            None,
            None,
        )
        .await
        .unwrap();

        // Fill kernel socket buffers until the writer blocks, then fill the 256-slot queue.
        let chunk = Bytes::from(vec![0x5au8; 60 * 1024]);
        let fill_queue = || {
            for _ in 0..20_000 {
                match sess.write_tx.try_send(WriteCmd::Data {
                    stream_id: 1,
                    data: chunk.clone(),
                }) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => return true,
                    Err(TrySendError::Closed(_)) => panic!("writer closed early"),
                }
            }
            false
        };
        let mut full = false;
        for _ in 0..200 {
            if fill_queue() {
                tokio::time::sleep(Duration::from_millis(50)).await;
                if fill_queue() {
                    full = true;
                    break;
                }
            }
            tokio::task::yield_now().await;
        }
        assert!(full, "write queue never filled up");
        assert!(sess.write_tx.capacity() == 0, "writer is not blocked");

        sess.close();
        // Let the peer read again: it drains what is already in flight and must then see EOF.
        // Before the fix the writer kept draining the queue and then waited forever.
        let _ = resume_tx.send(());
        tokio::time::timeout(Duration::from_secs(5), srv)
            .await
            .expect("socket was not released after close() with a full write queue")
            .unwrap();
    }
}
