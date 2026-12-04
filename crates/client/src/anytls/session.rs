use super::stream::{AnyTlsRecvHalf, AnyTlsSendHalf, StreamGuard};
use crate::error::ConnectError;
use anyhow::{Context, Result, bail};
use bytes::{Bytes, BytesMut};
use dashmap::DashMap;
use protocol::anytls::{
    CMD_ALERT, CMD_FIN, CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_PSH, CMD_SERVER_SETTINGS,
    CMD_SETTINGS, CMD_SYN, CMD_SYNACK, CMD_UPDATE_PADDING_SCHEME, CMD_WASTE, FrameHeader,
    MAX_PSH_PAYLOAD, PROTOCOL_VERSION, PaddingFactory, PaddingShaper, decode_string_map,
    encode_auth_header, encode_frame, encode_string_map, read_frame,
};
use protocol::frame::TargetAddr;
use rustls::pki_types::ServerName;
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};

const CLIENT_IDENT: &str = concat!("game-accel-rs/", env!("CARGO_PKG_VERSION"));
const TCP_DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
const AUTH_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const SYNACK_WATCH_TIMEOUT: Duration = Duration::from_secs(3);
const STREAM_RX_QUEUE: usize = 128;
/// On a shared multiplexed session (UoT), how long the reader may wait for a single slow
/// stream whose 128-slot queue is full before evicting only that stream. Bounded so one
/// stalled consumer can never freeze every other UDP/DNS flow on the same TLS session.
pub(super) const SLOW_STREAM_SEND_TIMEOUT: Duration = Duration::from_secs(1);
const SESSION_TX_QUEUE: usize = 256;
const CLIENT_WRITE_BATCH_BYTES: usize = 64 * 1024;
const CLIENT_WRITE_BATCH_MAX_CMDS: usize = 32;

fn configure_tcp_keepalive(tcp: &TcpStream) {
    let sock = socket2::SockRef::from(tcp);
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    let _ = sock.set_tcp_keepalive(&ka);
}

#[derive(Debug)]
pub(super) enum WriteCmd {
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
pub(super) enum StreamEvent {
    Data(Bytes),
    SynAckOk,
    SynAckErr(String),
    Eof,
}

pub(super) struct StreamSlot {
    tx: mpsc::Sender<StreamEvent>,
    synack_notify: Mutex<Option<oneshot::Sender<()>>>,
    /// Start of the current receive-queue saturation episode (cleared when an event is
    /// accepted without waiting); bounds the TOTAL stall one slow stream may cause.
    congested_since: Mutex<Option<Instant>>,
}

/// Closes a session when dropped unless disarmed: used where an `await` holding a freshly
/// dialed session can be cancelled (probe races, connect timeouts), since the background
/// reader/writer tasks keep their own `Arc` and would otherwise keep the socket open until
/// the peer gives up.
pub(crate) struct SessionCloseGuard(Option<Arc<AnyTlsSession>>);

impl SessionCloseGuard {
    pub(crate) fn new(sess: Arc<AnyTlsSession>) -> Self {
        Self(Some(sess))
    }

    pub(crate) fn session(&self) -> &Arc<AnyTlsSession> {
        self.0
            .as_ref()
            .expect("guard holds a session until disarmed")
    }

    /// Keep the session open and hand it back.
    pub(crate) fn disarm(mut self) -> Arc<AnyTlsSession> {
        self.0.take().expect("guard holds a session until disarmed")
    }
}

impl Drop for SessionCloseGuard {
    fn drop(&mut self) {
        if let Some(sess) = self.0.take() {
            sess.close();
        }
    }
}

pub(super) type IdlePool = Arc<Mutex<BTreeMap<u64, (Instant, Arc<AnyTlsSession>)>>>;
pub(super) type AllSessions = Arc<Mutex<HashMap<u64, Weak<AnyTlsSession>>>>;

enum ServerReadOutcome {
    Frame(FrameHeader, Bytes),
    /// Peer explicitly sent non-AnyTLS bytes before authentication completed (e.g. `'H'` from an
    /// HTTP/1.1 fallback response when our password hash was rejected).
    PreAuthFallback(u8),
    Io(io::Error),
}

async fn read_server_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    verified_peer: bool,
) -> ServerReadOutcome {
    if verified_peer {
        return match read_frame(reader).await {
            Ok((hdr, payload)) => ServerReadOutcome::Frame(hdr, payload),
            Err(e) => ServerReadOutcome::Io(e),
        };
    }
    // Pre-auth: inspect the 1st command byte before reading `hdr.length` payload bytes.
    // - An immediate EOF / reset yields `Io(e)` (network/server drop, retryable on backup IPs).
    // - An out-of-range command byte (e.g. `0x48` `'H'` from `"HTTP/1.1 404..."`) proves the peer
    //   spoke non-AnyTLS fallback right away without misinterpreting `"1."` as a 12,590B frame.
    let mut cmd_byte = [0u8; 1];
    if let Err(e) = reader.read_exact(&mut cmd_byte).await {
        return ServerReadOutcome::Io(e);
    }
    if cmd_byte[0] > CMD_SERVER_SETTINGS {
        return ServerReadOutcome::PreAuthFallback(cmd_byte[0]);
    }
    let mut rest_hdr = [0u8; 6];
    if let Err(e) = reader.read_exact(&mut rest_hdr).await {
        return ServerReadOutcome::Io(e);
    }
    let raw_hdr = [
        cmd_byte[0],
        rest_hdr[0],
        rest_hdr[1],
        rest_hdr[2],
        rest_hdr[3],
        rest_hdr[4],
        rest_hdr[5],
    ];
    let hdr = FrameHeader::decode(&raw_hdr);
    if hdr.length == 0 {
        return ServerReadOutcome::Frame(hdr, Bytes::new());
    }
    let mut payload = vec![0u8; hdr.length as usize];
    if let Err(e) = reader.read_exact(&mut payload).await {
        return ServerReadOutcome::Io(e);
    }
    ServerReadOutcome::Frame(hdr, Bytes::from(payload))
}

pub(crate) struct AnyTlsSession {
    pub(super) seq: u64,
    pub(super) write_tx: mpsc::Sender<WriteCmd>,
    pub(super) streams: DashMap<u32, Arc<StreamSlot>>,
    next_stream_id: AtomicU32,
    peer_version: AtomicU8,
    closed: AtomicBool,
    closed_tx: watch::Sender<bool>,
    closed_rx: watch::Receiver<bool>,
    heart_waiters: DashMap<u32, oneshot::Sender<Instant>>,
    next_heart_id: AtomicU32,
    server_settings_rx: watch::Receiver<Option<u8>>,
    /// Populated ONLY when the peer sent explicit rejection evidence (`CMD_ALERT` or a
    /// non-AnyTLS fallback response before authentication completed).
    auth_rejected: Mutex<Option<String>>,
    /// First underlying transport I/O error observed on reader/writer before `close()`.
    disconnect_reason: Mutex<Option<String>>,
    /// Set to `true` once we receive any valid AnyTLS v2 server frame (`cmdServerSettings` or `cmdHeartResponse`).
    verified_peer: AtomicBool,
    pub(super) idle_pool: Option<IdlePool>,
    all_sessions: Option<AllSessions>,
    /// Shared multiplexed session (e.g. the UoT session carrying every UDP/DNS flow):
    /// a stream whose receive queue stays full beyond `SLOW_STREAM_SEND_TIMEOUT` is evicted
    /// instead of blocking the reader (and therefore every other stream) indefinitely.
    evict_slow_streams: AtomicBool,
    slow_stream_timeout_ms: AtomicU64,
}

impl AnyTlsSession {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn dial(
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
        Self::dial_with_timeouts(
            seq,
            server_addr,
            server_name,
            token,
            tls_config,
            padding,
            start_buffering,
            idle_pool,
            all_sessions,
            TCP_DIAL_TIMEOUT,
            TLS_HANDSHAKE_TIMEOUT,
            AUTH_WRITE_TIMEOUT,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn dial_with_timeouts(
        seq: u64,
        server_addr: SocketAddr,
        server_name: ServerName<'static>,
        token: &str,
        tls_config: Arc<rustls::ClientConfig>,
        padding: Arc<RwLock<PaddingFactory>>,
        start_buffering: bool,
        idle_pool: Option<IdlePool>,
        all_sessions: Option<AllSessions>,
        tcp_timeout: Duration,
        tls_timeout: Duration,
        auth_timeout: Duration,
    ) -> Result<Arc<Self>> {
        let tcp = tokio::time::timeout(tcp_timeout, TcpStream::connect(server_addr))
            .await
            .with_context(|| format!("TCP 连接 {server_addr} 超时"))?
            .with_context(|| format!("TCP 连接 {server_addr} 失败"))?;
        let _ = tcp.set_nodelay(true);
        configure_tcp_keepalive(&tcp);

        let connector = TlsConnector::from(tls_config);
        let mut tls = tokio::time::timeout(tls_timeout, connector.connect(server_name, tcp))
            .await
            .context("AnyTLS TLS 握手超时")?
            .context("AnyTLS TLS 握手失败")?;

        let (pad0_len, pad_md5) = {
            let pf = padding.read().unwrap_or_else(|e| e.into_inner());
            (pf.padding0_len(), pf.md5.clone())
        };
        let auth_hdr = encode_auth_header(token, pad0_len);
        tokio::time::timeout(auth_timeout, async {
            tls.write_all(&auth_hdr)
                .await
                .context("发送 AnyTLS 认证头失败")?;
            tls.flush().await.context("刷新 AnyTLS 认证头失败")
        })
        .await
        .context("发送 AnyTLS 认证头超时")??;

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
            auth_rejected: Mutex::new(None),
            disconnect_reason: Mutex::new(None),
            verified_peer: AtomicBool::new(false),
            idle_pool,
            all_sessions,
            evict_slow_streams: AtomicBool::new(false),
            slow_stream_timeout_ms: AtomicU64::new(SLOW_STREAM_SEND_TIMEOUT.as_millis() as u64),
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
            let mut wire = Vec::with_capacity(CLIENT_WRITE_BATCH_BYTES);
            let encode_into =
                |out: &mut Vec<u8>, shaper: &mut PaddingShaper, cmd: WriteCmd| -> bool {
                    match cmd {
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
                                Ok(bytes) => out.extend_from_slice(&bytes),
                                Err(e) => warn!("anytls encode control frame failed: {e:#}"),
                            }
                            false
                        }
                        WriteCmd::Data { stream_id, data } => {
                            for chunk in data.chunks(MAX_PSH_PAYLOAD) {
                                if let Ok(frame) = encode_frame(CMD_PSH, stream_id, chunk) {
                                    out.extend_from_slice(&frame);
                                }
                            }
                            false
                        }
                        WriteCmd::Close => true,
                    }
                };
            loop {
                if *writer_closed.borrow() {
                    break;
                }
                let first_cmd = tokio::select! {
                    biased;
                    _ = writer_closed.changed() => break,
                    c = write_rx.recv() => match c {
                        Some(cmd) => cmd,
                        None => break,
                    }
                };
                wire.clear();
                let mut should_close = encode_into(&mut wire, &mut shaper, first_cmd);
                let mut count = 1usize;

                // Only coalesce queued frames after the initial PaddingShaper phase finishes,
                // preserving exact per-packet TLS record shaping during session startup.
                while !should_close
                    && !shaper.is_shaping()
                    && wire.len() < CLIENT_WRITE_BATCH_BYTES
                    && count < CLIENT_WRITE_BATCH_MAX_CMDS
                {
                    match write_rx.try_recv() {
                        Ok(next) => {
                            should_close = encode_into(&mut wire, &mut shaper, next);
                            count += 1;
                        }
                        Err(_) => break,
                    }
                }

                if !wire.is_empty() {
                    let records = {
                        let pf = writer_padding.read().unwrap_or_else(|e| e.into_inner());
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
                            writer_sess
                                .disconnect_reason
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .get_or_insert_with(|| format!("AnyTLS 写入连接断开: {e}"));
                            // Give `reader_task` a brief window to consume any pending `CMD_ALERT`
                            // or HTTP fallback bytes already sitting in `tls_read` before firing
                            // `closed_rx` (which cancels `reader_task`).
                            let _ = tokio::time::timeout(
                                Duration::from_millis(100),
                                writer_closed.changed(),
                            )
                            .await;
                            writer_sess.close();
                            return;
                        }
                    }
                }
                if should_close {
                    break;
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
                let verified = reader_sess.verified_peer.load(Ordering::Relaxed);
                let frame_res = tokio::select! {
                    biased;
                    _ = reader_closed.changed() => {
                        if *reader_closed.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = read_server_frame(&mut tls_read, verified) => res,
                };
                let (hdr, payload) = match frame_res {
                    ServerReadOutcome::Frame(hdr, payload) => (hdr, payload),
                    ServerReadOutcome::PreAuthFallback(other) => {
                        debug!(
                            "anytls session {} received non-AnyTLS pre-auth byte 0x{other:02x}",
                            reader_sess.seq
                        );
                        *reader_sess
                            .auth_rejected
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = Some(format!(
                            "AnyTLS 鉴权失败（收到非 AnyTLS 回退响应 0x{other:02x}，请检查密钥）"
                        ));
                        break;
                    }
                    ServerReadOutcome::Io(e) => {
                        debug!("anytls session {} read ended: {e}", reader_sess.seq);
                        reader_sess
                            .disconnect_reason
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .get_or_insert_with(|| format!("AnyTLS 连接断开: {e}"));
                        break;
                    }
                };
                match hdr.cmd {
                    CMD_PSH => {
                        if !payload.is_empty()
                            && let Some(slot) =
                                reader_sess.streams.get(&hdr.stream_id).map(|e| e.clone())
                        {
                            reader_sess
                                .deliver(hdr.stream_id, &slot, StreamEvent::Data(payload))
                                .await;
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
                                reader_sess
                                    .deliver(hdr.stream_id, &slot, StreamEvent::SynAckOk)
                                    .await;
                            } else {
                                let msg = String::from_utf8_lossy(&payload).into_owned();
                                reader_sess.streams.remove(&hdr.stream_id);
                                reader_sess
                                    .deliver(hdr.stream_id, &slot, StreamEvent::SynAckErr(msg))
                                    .await;
                            }
                        }
                    }
                    CMD_FIN => {
                        if let Some((_, slot)) = reader_sess.streams.remove(&hdr.stream_id) {
                            // Never block on FIN: if the queue is full, dropping our last
                            // `Sender` (the slot) closes the channel, which the receiver
                            // observes as EOF right after draining the queued data.
                            let _ = slot.tx.try_send(StreamEvent::Eof);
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
                            *reader_padding.write().unwrap_or_else(|e| e.into_inner()) = updated;
                        }
                    }
                    CMD_ALERT => {
                        let msg = String::from_utf8_lossy(&payload).into_owned();
                        warn!("AnyTLS server alert: {msg}");
                        *reader_sess
                            .auth_rejected
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) =
                            Some(format!("服务端拒绝连接: {msg}"));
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
                        if !reader_sess.verified_peer.load(Ordering::Relaxed) {
                            debug!(
                                "anytls session {} received unexpected pre-auth cmd 0x{other:02x}",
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
        // Guarded: if this `await` is cancelled, the just-spawned tasks must not keep the socket.
        let guard = SessionCloseGuard::new(session);
        let settings_payload = encode_string_map(&[
            ("v", &PROTOCOL_VERSION.to_string()),
            ("client", CLIENT_IDENT),
            ("padding-md5", &pad_md5),
        ]);
        guard
            .session()
            .write_tx
            .send(WriteCmd::Control {
                cmd: CMD_SETTINGS,
                stream_id: 0,
                data: settings_payload,
                set_buffering: Some(start_buffering),
            })
            .await
            .map_err(|_| anyhow::anyhow!("发送 AnyTLS cmdSettings 失败"))?;

        Ok(guard.disarm())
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

    /// Mark this session as a shared multiplexed session whose slow streams get evicted
    /// (see [`SLOW_STREAM_SEND_TIMEOUT`]) instead of applying head-of-line backpressure.
    pub(super) fn set_evict_slow_streams(&self, on: bool) {
        self.evict_slow_streams.store(on, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(super) fn set_slow_stream_timeout(&self, timeout: Duration) {
        self.slow_stream_timeout_ms
            .store(timeout.as_millis() as u64, Ordering::Relaxed);
    }

    /// Deliver an inbound event to one stream from the reader task.
    ///
    /// Fast path is a non-blocking `try_send`. When the stream's queue is full:
    /// - dedicated (pooled TCP) sessions keep classic backpressure (await the consumer);
    /// - shared sessions wait at most `slow_stream_timeout`, then evict ONLY that stream
    ///   (unregister + `cmdFIN` to the server) so every other stream keeps flowing.
    async fn deliver(&self, stream_id: u32, slot: &StreamSlot, ev: StreamEvent) {
        let ev = match slot.tx.try_send(ev) {
            Ok(()) => {
                *slot
                    .congested_since
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = None;
                return;
            }
            Err(mpsc::error::TrySendError::Closed(_)) => return,
            Err(mpsc::error::TrySendError::Full(ev)) => ev,
        };
        if !self.evict_slow_streams.load(Ordering::Relaxed) {
            let _ = slot.tx.send(ev).await;
            return;
        }
        // Cumulative stall budget per saturation episode: a consumer that frees one slot just
        // before each wait would expire can no longer delay the other streams indefinitely.
        let timeout = Duration::from_millis(self.slow_stream_timeout_ms.load(Ordering::Relaxed));
        let now = Instant::now();
        let since = *slot
            .congested_since
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_or_insert(now);
        let budget = timeout.saturating_sub(now.saturating_duration_since(since));
        let delivered =
            !budget.is_zero() && tokio::time::timeout(budget, slot.tx.send(ev)).await.is_ok();
        if !delivered {
            warn!(
                "anytls session {}: stream {stream_id} kept its receive queue saturated for {:?}, evicting slow stream",
                self.seq, timeout
            );
            self.evict_stream(stream_id);
        }
    }

    /// Unregister a stream and tell the server to close it. Dropping the registry's `Sender`
    /// lets the local receiver drain what is already queued and then observe EOF.
    pub(super) fn evict_stream(&self, stream_id: u32) {
        if self.streams.remove(&stream_id).is_some() {
            self.send_fin_reliably(stream_id);
        }
    }

    /// Enqueue `cmdFIN` without losing it when the write queue is momentarily full: fast path
    /// `try_send`, otherwise a tiny task waits for room (it ends by itself once the session
    /// writer goes away). Callers must have just removed `stream_id` from `streams`, which also
    /// stops `StreamGuard` from sending a duplicate.
    pub(super) fn send_fin_reliably(&self, stream_id: u32) {
        if self.is_closed() {
            return;
        }
        let cmd = WriteCmd::Control {
            cmd: CMD_FIN,
            stream_id,
            data: Vec::new(),
            set_buffering: None,
        };
        if let Err(mpsc::error::TrySendError::Full(cmd)) = self.write_tx.try_send(cmd) {
            let tx = self.write_tx.clone();
            tokio::spawn(async move {
                let _ = tx.send(cmd).await;
            });
        }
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

    /// Build the error for a closed session across every exit path (`is_closed`, closed
    /// `write_tx`, or dropped heartbeat waiter) so explicit `AuthRejected` evidence (`CMD_ALERT`
    /// or pre-auth fallback) is never lost when the reader closed the session before `ping_rtt`
    /// started or while enqueuing the heartbeat.
    fn closed_session_error(&self, fallback: &str) -> anyhow::Error {
        if let Some(detail) = self
            .auth_rejected
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return ConnectError::AuthRejected { detail }.into();
        }
        if let Some(reason) = self
            .disconnect_reason
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return anyhow::anyhow!("{reason}");
        }
        anyhow::anyhow!("{fallback}")
    }

    /// Send an AnyTLS v2 `cmdHeartRequest` and measure round-trip latency.
    pub(crate) async fn ping_rtt(&self, timeout: Duration) -> Result<u64> {
        if self.is_closed() {
            return Err(self.closed_session_error("AnyTLS 会话已关闭"));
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
            return Err(self.closed_session_error("发送 AnyTLS 心跳失败"));
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(done_at)) => Ok(done_at.saturating_duration_since(started).as_millis() as u64),
            Ok(Err(_)) => {
                self.heart_waiters.remove(&hid);
                Err(self.closed_session_error("AnyTLS 连接在心跳期间断开"))
            }
            Err(_) => {
                self.heart_waiters.remove(&hid);
                bail!("AnyTLS 心跳超时")
            }
        }
    }

    /// Wait briefly for initial `cmdServerSettings` + `cmdHeartResponse` to verify auth & RTT.
    pub(super) async fn verify_v2_and_measure_rtt(&self, timeout: Duration) -> Result<u64> {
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
                    debug!(
                        "anytls session {} synack timeout on stream {}",
                        sess.seq, sid
                    );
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
                congested_since: Mutex::new(None),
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

        let guard = Arc::new(StreamGuard::new(self.clone(), sid, return_to_pool));
        let send = AnyTlsSendHalf::new(guard.clone());
        let recv = AnyTlsRecvHalf::new(guard, ev_rx);
        Ok((send, recv))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quic::build_rustls_client_config;

    /// Evicting a slow stream while the session write queue is full must still deliver
    /// `cmdFIN` (otherwise the server keeps the stream + its UDP socket forever).
    #[tokio::test]
    async fn evicted_stream_fin_survives_full_write_queue() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio::io::AsyncReadExt;

        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
        let srv_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (resume_tx, resume_rx) = oneshot::channel::<()>();

        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let _ = resume_rx.await;
            let mut hdr = [0u8; 34];
            tls.read_exact(&mut hdr).await.unwrap();
            let pad = u16::from_be_bytes([hdr[32], hdr[33]]) as usize;
            let mut skip = vec![0u8; pad];
            tls.read_exact(&mut skip).await.unwrap();
            loop {
                match read_frame(&mut tls).await {
                    Ok((h, _)) if h.cmd == CMD_FIN && h.stream_id == 99 => return true,
                    Ok(_) => {}
                    Err(_) => return false,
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

        // Fill kernel buffers until the writer blocks, then fill the write queue completely.
        let chunk = Bytes::from(vec![0x5au8; 60 * 1024]);
        let mut full = false;
        for _ in 0..400 {
            while sess
                .write_tx
                .try_send(WriteCmd::Data {
                    stream_id: 1,
                    data: chunk.clone(),
                })
                .is_ok()
            {}
            tokio::time::sleep(Duration::from_millis(20)).await;
            if sess.write_tx.capacity() == 0 {
                full = true;
                break;
            }
        }
        assert!(full, "write queue never filled up");

        let (tx, _rx) = mpsc::channel(1);
        sess.streams.insert(
            99,
            Arc::new(StreamSlot {
                tx,
                synack_notify: Mutex::new(None),
                congested_since: Mutex::new(None),
            }),
        );
        sess.evict_stream(99);
        assert!(!sess.streams.contains_key(&99));

        let _ = resume_tx.send(());
        let got_fin = tokio::time::timeout(Duration::from_secs(20), srv)
            .await
            .expect("server never saw cmdFIN for the evicted stream")
            .unwrap();
        assert!(got_fin, "cmdFIN for the evicted stream was lost");
        sess.close();
    }

    /// Pre-auth connection drop / TCP reset (after TLS handshake + heartbeat send, before any
    /// server frame arrives) must stay retryable (`ConnectError::Other`) so multi-IP nodes try
    /// backup addresses instead of misreporting a bad password. Explicit `CMD_ALERT` and HTTP
    /// fallback responses must still return `ConnectError::AuthRejected`.
    #[tokio::test]
    async fn pre_auth_disconnect_stays_retryable_while_explicit_rejection_is_not() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
        let srv_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));

        // 1. Peer accepts TLS, reads auth + heartbeat, then drops without sending any frame.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let drop_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.clone().accept(tcp).await.unwrap();
            let mut sink = [0u8; 128];
            let _ = tls.read(&mut sink).await;
            // Abrupt drop before sending any server frame (simulates network reset / dead edge).
            drop(tls);
        });

        let sess = AnyTlsSession::dial(
            1,
            drop_addr,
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
        let err = sess.ping_rtt(Duration::from_secs(2)).await.unwrap_err();
        let classified = crate::classify(&err);
        assert!(
            classified.is_retryable(),
            "pre-auth network drop must be retryable, got: {classified:?}"
        );

        // 2. Peer explicitly sends CMD_ALERT -> non-retryable AuthRejected.
        let cert2 = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let srv_cfg2 = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert2.cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert2.key_pair.serialize_der())),
            )
            .unwrap();
        let acceptor2 = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg2));
        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let alert_addr = listener2.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = listener2.accept().await.unwrap();
            let mut tls = acceptor2.accept(tcp).await.unwrap();
            let mut hdr = [0u8; 34];
            tls.read_exact(&mut hdr).await.unwrap();
            let pad = u16::from_be_bytes([hdr[32], hdr[33]]) as usize;
            let mut skip = vec![0u8; pad];
            tls.read_exact(&mut skip).await.unwrap();
            let alert = encode_frame(CMD_ALERT, 0, b"bad token").unwrap();
            tls.write_all(&alert).await.unwrap();
            let _ = tls.shutdown().await;
            let mut sink = [0u8; 256];
            while matches!(
                tokio::time::timeout(Duration::from_millis(100), tls.read(&mut sink)).await,
                Ok(Ok(n)) if n > 0
            ) {}
        });

        let sess2 = AnyTlsSession::dial(
            2,
            alert_addr,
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
        let err2 = sess2.ping_rtt(Duration::from_secs(2)).await.unwrap_err();
        assert!(
            !crate::classify(&err2).is_retryable(),
            "CMD_ALERT must classify as non-retryable AuthRejected"
        );

        // 3. Even if the reader already received CMD_ALERT and closed the session *before*
        // `ping_rtt()` is called, the early `is_closed()` exit must still return AuthRejected.
        let cert3 = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let srv_cfg3 = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert3.cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert3.key_pair.serialize_der())),
            )
            .unwrap();
        let acceptor3 = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg3));
        let listener3 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let early_alert_addr = listener3.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = listener3.accept().await.unwrap();
            let mut tls = acceptor3.accept(tcp).await.unwrap();
            // Immediately send CMD_ALERT without waiting for cmdHeartRequest.
            let alert = encode_frame(CMD_ALERT, 0, b"rejected immediately").unwrap();
            tls.write_all(&alert).await.unwrap();
            let _ = tls.shutdown().await;
            let mut sink = [0u8; 256];
            while matches!(
                tokio::time::timeout(Duration::from_millis(100), tls.read(&mut sink)).await,
                Ok(Ok(n)) if n > 0
            ) {}
        });

        let sess3 = AnyTlsSession::dial(
            3,
            early_alert_addr,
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
        for _ in 0..100 {
            if sess3.is_closed() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            sess3.is_closed(),
            "reader must have closed the session before ping_rtt"
        );
        let err3 = sess3.ping_rtt(Duration::from_secs(2)).await.unwrap_err();
        assert!(
            matches!(crate::classify(&err3), ConnectError::AuthRejected { .. }),
            "early-closed session after CMD_ALERT must still return AuthRejected, got: {err3:#}"
        );
    }

    #[tokio::test]
    async fn dial_times_out_on_stalled_tls_handshake() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Accept TCP and hold the socket open without speaking TLS.
        let stall_server = tokio::spawn(async move {
            let (_sock, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let tls_cfg = Arc::new(build_rustls_client_config(true, None));
        let padding = Arc::new(RwLock::new(PaddingFactory::default_scheme()));
        let sni = ServerName::try_from("localhost").unwrap().to_owned();

        let started = Instant::now();
        let err = AnyTlsSession::dial_with_timeouts(
            1,
            addr,
            sni,
            "test-token",
            tls_cfg,
            padding,
            false,
            None,
            None,
            Duration::from_secs(2),
            Duration::from_millis(120),
            Duration::from_secs(2),
        )
        .await
        .err()
        .expect("stalled TLS handshake must time out");

        assert!(
            format!("{err:#}").contains("超时"),
            "unexpected error: {err:#}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "dial took too long: {:?}",
            started.elapsed()
        );
        stall_server.abort();
    }
}
