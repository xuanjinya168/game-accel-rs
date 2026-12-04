use super::stream::{AnyTlsRecvHalf, AnyTlsSendHalf, StreamGuard};
use crate::error::ConnectError;
use anyhow::{Context, Result, bail};
use bytes::{Bytes, BytesMut};
use dashmap::DashMap;
use protocol::anytls::{
    CMD_ALERT, CMD_FIN, CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_PSH, CMD_SERVER_SETTINGS,
    CMD_SETTINGS, CMD_SYN, CMD_SYNACK, CMD_UPDATE_PADDING_SCHEME, CMD_WASTE, MAX_PSH_PAYLOAD,
    PROTOCOL_VERSION, PaddingFactory, PaddingShaper, decode_string_map, encode_auth_header,
    encode_frame, encode_string_map, read_frame,
};
use protocol::frame::TargetAddr;
use rustls::pki_types::ServerName;
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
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
}

pub(super) type IdlePool = Arc<Mutex<BTreeMap<u64, (Instant, Arc<AnyTlsSession>)>>>;
pub(super) type AllSessions = Arc<Mutex<HashMap<u64, Weak<AnyTlsSession>>>>;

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
    alert_msg: Mutex<Option<String>>,
    /// Set to `true` once we receive any valid AnyTLS v2 server frame (`cmdServerSettings` or `cmdHeartResponse`).
    verified_peer: AtomicBool,
    pub(super) idle_pool: Option<IdlePool>,
    all_sessions: Option<AllSessions>,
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
                            *reader_padding.write().unwrap_or_else(|e| e.into_inner()) = updated;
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
