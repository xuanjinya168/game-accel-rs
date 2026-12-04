//! Native AnyTLS v2 server listener sharing the same TLS certificate, user tokens,
//! traffic counters, quota/expiry kicks, access logs, and tunnel-only Web Admin Panel
//! as the QUIC (`gacl://` + `hysteria2://`) listener.
//!
//! Non-AnyTLS connections (browsers, active probes) are seamlessly forwarded to
//! `--tcp-fallback` (e.g., local Nginx static blog) or served directly from `--masquerade-dir`.

use crate::dns;
use crate::masquerade::serve_masquerade_h1;
use crate::nat::bind_nat_socket;
use crate::store::{ActiveConn, AnyTlsAuthResult, AppState};
use crate::{PanelRoute, StreamContext, TCP_CONNECT_TIMEOUT, TcpAuditMeta, splice_and_audit_tcp};
use anyhow::{Context, Result, bail};
use bytes::Bytes;
use dashmap::DashMap;
use protocol::anytls::{
    CMD_ALERT, CMD_FIN, CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_PSH, CMD_SERVER_SETTINGS,
    CMD_SETTINGS, CMD_SYN, CMD_SYNACK, CMD_UPDATE_PADDING_SCHEME, CMD_WASTE, MAX_PSH_PAYLOAD,
    PROTOCOL_VERSION, PaddingFactory, UotRequest, decode_string_map, encode_frame,
    encode_string_map, encode_uot_packet, is_uot_v1_target, is_uot_v2_target, read_frame,
    read_uot_packet,
};
use protocol::domain::{AccessLogRecord, AccessOutcome};
use protocol::frame::TargetAddr;
use protocol::sniff::extract_root_domain;
use std::collections::HashSet;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const AUTH_READ_TIMEOUT: Duration = Duration::from_secs(3);
const FALLBACK_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_ANYTLS_CONCURRENT_CONNS: usize = 1024;
const SERVER_TX_QUEUE: usize = 256;
const SERVER_WRITE_BATCH_BYTES: usize = 64 * 1024;
const SERVER_WRITE_BATCH_MAX_CMDS: usize = 32;
const STREAM_RX_QUEUE: usize = 128;
/// Total head-of-line budget ONE datagram (UoT) stream may cost the shared session reader
/// while its queue stays saturated, so a UoT flow stuck on DNS / UDP (or a consumer that
/// frees a slot just before each timeout) never keeps delaying the other game flows or
/// heartbeat frames multiplexed on the same TLS session.
const SLOW_UOT_STREAM_TIMEOUT: Duration = Duration::from_secs(1);

/// Per-stream registry entry of a server AnyTLS session.
#[derive(Clone)]
struct ServerStreamSlot {
    tx: mpsc::Sender<Bytes>,
    /// Set once the stream turns out to be UoT (datagram semantics): such a stream is evicted
    /// instead of applying head-of-line backpressure to the whole session. Plain TCP streams
    /// keep classic backpressure (dropping bytes there would corrupt the byte stream).
    datagram: Arc<AtomicBool>,
    /// When this stream's queue was first found full in the current saturation episode.
    /// Cleared only when a frame is accepted WITHOUT waiting, so the stall budget is
    /// cumulative across waits instead of restarting on every frame.
    congested_since: Arc<std::sync::Mutex<Option<tokio::time::Instant>>>,
}

impl ServerStreamSlot {
    fn new(tx: mpsc::Sender<Bytes>, datagram: Arc<AtomicBool>) -> Self {
        Self {
            tx,
            datagram,
            congested_since: Arc::new(std::sync::Mutex::new(None)),
        }
    }
}

type StreamMap = Arc<DashMap<u32, ServerStreamSlot>>;

/// Enqueue `cmdFIN` without ever losing it: fast path `try_send`; if the write queue is full,
/// a tiny task waits for room (it ends by itself when the session writer goes away).
fn send_fin_reliably(write_tx: &mpsc::Sender<ServerWriteCmd>, stream_id: u32) {
    let cmd = ServerWriteCmd::Frame {
        cmd: CMD_FIN,
        stream_id,
        data: Vec::new(),
    };
    if let Err(TrySendError::Full(cmd)) = write_tx.try_send(cmd) {
        let tx = write_tx.clone();
        tokio::spawn(async move {
            let _ = tx.send(cmd).await;
        });
    }
}

/// Deliver one inbound `cmdPSH` payload from the shared session reader to its stream.
async fn dispatch_psh(
    streams: &StreamMap,
    write_tx: &mpsc::Sender<ServerWriteCmd>,
    stream_id: u32,
    payload: Bytes,
    slow_timeout: Duration,
) {
    let Some(slot) = streams.get(&stream_id).map(|e| e.clone()) else {
        return;
    };
    let payload = match slot.tx.try_send(payload) {
        Ok(()) => {
            *slot
                .congested_since
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            return;
        }
        Err(TrySendError::Closed(_)) => return,
        Err(TrySendError::Full(p)) => p,
    };
    if !slot.datagram.load(Ordering::Acquire) {
        let _ = slot.tx.send(payload).await;
        return;
    }
    let now = tokio::time::Instant::now();
    let since = *slot
        .congested_since
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_or_insert(now);
    let budget = slow_timeout.saturating_sub(now.saturating_duration_since(since));
    let delivered = !budget.is_zero()
        && tokio::time::timeout(budget, slot.tx.send(payload))
            .await
            .is_ok();
    if !delivered {
        warn!(
            "AnyTLS UoT stream {stream_id} kept its receive queue saturated for {slow_timeout:?}; evicting slow stream"
        );
        if streams.remove(&stream_id).is_some() {
            send_fin_reliably(write_tx, stream_id);
        }
    }
}

pub(crate) struct AnyTlsServerOptions {
    pub(crate) listen: SocketAddr,
    pub(crate) tls_config: Arc<rustls::ServerConfig>,
    pub(crate) state: Arc<AppState>,
    pub(crate) panel_route: Option<Arc<PanelRoute>>,
    pub(crate) fallback_addr: Option<SocketAddr>,
    pub(crate) masquerade_dir: Option<Arc<PathBuf>>,
}

pub(crate) async fn run_anytls_server(opts: AnyTlsServerOptions) -> Result<()> {
    let listener = TcpListener::bind(opts.listen)
        .await
        .with_context(|| format!("bind AnyTLS TCP listener {}", opts.listen))?;
    let acceptor = TlsAcceptor::from(opts.tls_config);
    let padding = Arc::new(PaddingFactory::default_scheme());
    let conn_slots = Arc::new(Semaphore::new(MAX_ANYTLS_CONCURRENT_CONNS));

    info!("AnyTLS TCP server listening on tls://{}", opts.listen);
    if let Some(fb) = opts.fallback_addr {
        info!("AnyTLS TCP fallback enabled -> {fb}");
    } else if let Some(dir) = &opts.masquerade_dir {
        info!("AnyTLS HTTP/1.1 static masquerade enabled from {dir:?}");
    }

    loop {
        let (tcp, remote) = listener.accept().await?;
        let Ok(permit) = conn_slots.clone().try_acquire_owned() else {
            warn!(
                "AnyTLS concurrent connection cap ({MAX_ANYTLS_CONCURRENT_CONNS}) reached; dropping {}",
                remote
            );
            drop(tcp);
            continue;
        };
        let _ = tcp.set_nodelay(true);
        let sock = socket2::SockRef::from(&tcp);
        let ka = socket2::TcpKeepalive::new()
            .with_time(Duration::from_secs(30))
            .with_interval(Duration::from_secs(10));
        let _ = sock.set_tcp_keepalive(&ka);
        let acceptor = acceptor.clone();
        let state = opts.state.clone();
        let panel_route = opts.panel_route.clone();
        let fallback_addr = opts.fallback_addr;
        let masquerade_dir = opts.masquerade_dir.clone();
        let padding = padding.clone();

        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = handle_anytls_tcp_conn(
                tcp,
                remote,
                acceptor,
                state,
                panel_route,
                fallback_addr,
                masquerade_dir,
                padding,
            )
            .await
            {
                debug!("AnyTLS connection {} ended: {:#}", remote, e);
            }
        });
    }
}

struct PrefixedReader<R> {
    prefix: Vec<u8>,
    pos: usize,
    inner: R,
}

impl<R> PrefixedReader<R> {
    fn new(prefix: Vec<u8>, inner: R) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for PrefixedReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let avail = &self.prefix[self.pos..];
            let take = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..take]);
            self.pos += take;
            if self.pos == self.prefix.len() {
                self.prefix.clear();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

fn looks_like_http_request(buf: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"PRI ",
    ];
    METHODS.iter().any(|m| buf.starts_with(m))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_anytls_tcp_conn(
    tcp: TcpStream,
    remote: SocketAddr,
    acceptor: TlsAcceptor,
    state: Arc<AppState>,
    panel_route: Option<Arc<PanelRoute>>,
    fallback_addr: Option<SocketAddr>,
    masquerade_dir: Option<Arc<PathBuf>>,
    padding: Arc<PaddingFactory>,
) -> Result<()> {
    let mut tls = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
        .await
        .context("AnyTLS TLS handshake timeout")?
        .context("AnyTLS TLS handshake failed")?;

    // Read initial auth header (32B SHA-256 + 2B padding0 len).
    // Stop early and fall back immediately if we see a clear HTTP request or EOF/timeout.
    let mut initial = Vec::with_capacity(256);
    let mut tmp = [0u8; 1024];
    let deadline = Instant::now() + AUTH_READ_TIMEOUT;
    while initial.len() < 34 {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        match tokio::time::timeout(rem, tls.read(&mut tmp)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                initial.extend_from_slice(&tmp[..n]);
                if looks_like_http_request(&initial) {
                    break;
                }
            }
            Ok(Err(_)) | Err(_) => break,
        }
    }

    if initial.is_empty() {
        return Ok(());
    }

    if initial.len() < 34 || looks_like_http_request(&initial) {
        return run_fallback(tls, &initial, fallback_addr, masquerade_dir.as_deref()).await;
    }

    let mut hash = [0u8; 32];
    hash.copy_from_slice(&initial[..32]);

    let client_ip = remote.ip().to_string();
    let ticket = match state.authenticate_token_sha256(&hash) {
        AnyTlsAuthResult::Ok(t) => t,
        AnyTlsAuthResult::NotFound => {
            return run_fallback(tls, &initial, fallback_addr, masquerade_dir.as_deref()).await;
        }
        AnyTlsAuthResult::Denied(e) => {
            state.record_access(AccessLogRecord {
                link_id: String::new(),
                link_name: "未授权客户端 (AnyTLS)".to_string(),
                client_ip,
                proto: "AUTH".to_string(),
                root_domain: "-".to_string(),
                target: format!("{e:#}"),
                tx_bytes: 0,
                rx_bytes: 0,
                duration_ms: 0,
                outcome: AccessOutcome::Denied,
            });
            if let Ok(alert) = encode_frame(CMD_ALERT, 0, format!("{e:#}").as_bytes()) {
                let _ = tls.write_all(&alert).await;
                let _ = tls.shutdown().await;
                lingering_drain_tls(&mut tls).await;
            }
            return Err(e);
        }
    };

    let pad0_len = u16::from_be_bytes([initial[32], initial[33]]) as usize;
    let total_auth_len = 34 + pad0_len;
    if initial.len() < total_auth_len {
        let need = total_auth_len - initial.len();
        let mut rest = vec![0u8; need];
        tokio::time::timeout(AUTH_READ_TIMEOUT, tls.read_exact(&mut rest))
            .await
            .context("read AnyTLS padding0 timeout")?
            .context("read AnyTLS padding0")?;
        initial.extend_from_slice(&rest);
    }
    let leftover = initial.split_off(total_auth_len);

    let (kick_tx, kick_rx) = watch::channel(false);
    let Some(_conn_guard) = state.register_conn(&ticket, ActiveConn::Tcp(kick_tx)) else {
        bail!("link '{}' revoked before registration", ticket.link_name);
    };

    info!(
        "AnyTLS client {} authenticated as link '{}' ({})",
        remote, ticket.link_name, ticket.link_id
    );

    let ctx = Arc::new(StreamContext {
        counters: ticket.counters.clone(),
        state,
        link_id: ticket.link_id.clone(),
        link_name: ticket.link_name.clone(),
        client_ip,
        panel_route,
    });

    run_anytls_session(tls, leftover, kick_rx, ctx, padding).await
}

/// Briefly drain pipelined client bytes after `tls.shutdown()` before dropping `TcpStream` so
/// the OS TCP stack does not replace our outgoing `CMD_ALERT` / HTTP 404 response with an
/// abortive `RST` (`WSAECONNABORTED` / `ECONNRESET`) when `SO_RCVBUF` is non-empty.
async fn lingering_drain_tls(tls: &mut tokio_rustls::server::TlsStream<TcpStream>) {
    let deadline = Instant::now() + Duration::from_millis(100);
    let mut drained = 0usize;
    let mut sink = [0u8; 1024];
    while drained < 8192 {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        match tokio::time::timeout(rem, tls.read(&mut sink)).await {
            Ok(Ok(n)) if n > 0 => drained += n,
            _ => break,
        }
    }
}

async fn run_fallback(
    mut tls: tokio_rustls::server::TlsStream<TcpStream>,
    initial: &[u8],
    fallback_addr: Option<SocketAddr>,
    masquerade_dir: Option<&PathBuf>,
) -> Result<()> {
    if let Some(addr) = fallback_addr {
        let mut backend = tokio::time::timeout(FALLBACK_CONNECT_TIMEOUT, TcpStream::connect(addr))
            .await
            .context("fallback backend connect timeout")?
            .with_context(|| format!("connect fallback backend {addr}"))?;
        let _ = backend.set_nodelay(true);
        backend.write_all(initial).await?;
        let _ = tokio::io::copy_bidirectional(&mut tls, &mut backend).await;
        return Ok(());
    }
    if masquerade_dir.is_some() {
        let _ = serve_masquerade_h1(&mut tls, initial, masquerade_dir.map(PathBuf::as_path)).await;
        lingering_drain_tls(&mut tls).await;
    }
    Ok(())
}

enum ServerWriteCmd {
    Frame {
        cmd: u8,
        stream_id: u32,
        data: Vec<u8>,
    },
    Data {
        stream_id: u32,
        data: Bytes,
    },
    Close,
}

async fn run_anytls_session(
    tls: tokio_rustls::server::TlsStream<TcpStream>,
    leftover: Vec<u8>,
    mut kick_rx: watch::Receiver<bool>,
    ctx: Arc<StreamContext>,
    padding: Arc<PaddingFactory>,
) -> Result<()> {
    let (tls_read, mut tls_write) = tokio::io::split(tls);
    let mut reader = PrefixedReader::new(leftover, tls_read);

    let (write_tx, mut write_rx) = mpsc::channel::<ServerWriteCmd>(SERVER_TX_QUEUE);
    let session_closed = Arc::new(AtomicBool::new(false));
    let writer_closed = session_closed.clone();
    let writer_task = tokio::spawn(async move {
        let mut batch = Vec::with_capacity(SERVER_WRITE_BATCH_BYTES);
        let append_cmd = |out: &mut Vec<u8>, cmd: ServerWriteCmd| -> bool {
            match cmd {
                ServerWriteCmd::Frame {
                    cmd,
                    stream_id,
                    data,
                } => {
                    if let Ok(wire) = encode_frame(cmd, stream_id, &data) {
                        out.extend_from_slice(&wire);
                    }
                    false
                }
                ServerWriteCmd::Data { stream_id, data } => {
                    for chunk in data.chunks(MAX_PSH_PAYLOAD) {
                        if let Ok(wire) = encode_frame(CMD_PSH, stream_id, chunk) {
                            out.extend_from_slice(&wire);
                        }
                    }
                    false
                }
                ServerWriteCmd::Close => true,
            }
        };

        while let Some(first_cmd) = write_rx.recv().await {
            batch.clear();
            let mut should_close = append_cmd(&mut batch, first_cmd);
            let mut count = 1usize;
            while !should_close
                && batch.len() < SERVER_WRITE_BATCH_BYTES
                && count < SERVER_WRITE_BATCH_MAX_CMDS
            {
                match write_rx.try_recv() {
                    Ok(next) => {
                        should_close = append_cmd(&mut batch, next);
                        count += 1;
                    }
                    Err(_) => break,
                }
            }

            if !batch.is_empty()
                && (tls_write.write_all(&batch).await.is_err() || tls_write.flush().await.is_err())
            {
                break;
            }
            if should_close {
                let _ = tls_write.shutdown().await;
                break;
            }
        }
        writer_closed.store(true, Ordering::Release);
    });

    let streams: StreamMap = Arc::new(DashMap::new());
    let peer_version = Arc::new(AtomicU8::new(1));
    let mut received_settings = false;

    loop {
        if *kick_rx.borrow() || session_closed.load(Ordering::Acquire) {
            break;
        }
        let next_frame = tokio::select! {
            biased;
            _ = kick_rx.changed() => {
                info!("AnyTLS session kicked for link '{}'", ctx.link_name);
                break;
            }
            res = tokio::time::timeout(SESSION_IDLE_TIMEOUT, read_frame(&mut reader)) => res,
        };

        let (hdr, payload) = match next_frame {
            Ok(Ok(f)) => f,
            Ok(Err(e)) => {
                debug!("AnyTLS session read ended: {e}");
                break;
            }
            Err(_) => {
                debug!("AnyTLS session idle timeout");
                break;
            }
        };

        match hdr.cmd {
            CMD_SETTINGS => {
                received_settings = true;
                let map = decode_string_map(&payload);
                if map.get("padding-md5").map(String::as_str) != Some(padding.md5.as_str()) {
                    let _ = write_tx
                        .send(ServerWriteCmd::Frame {
                            cmd: CMD_UPDATE_PADDING_SCHEME,
                            stream_id: 0,
                            data: padding.raw_scheme.clone(),
                        })
                        .await;
                }
                if let Some(v) = map.get("v").and_then(|s| s.parse::<u8>().ok())
                    && v >= 2
                {
                    peer_version.store(v, Ordering::Relaxed);
                    let srv_settings = encode_string_map(&[("v", &PROTOCOL_VERSION.to_string())]);
                    let _ = write_tx
                        .send(ServerWriteCmd::Frame {
                            cmd: CMD_SERVER_SETTINGS,
                            stream_id: 0,
                            data: srv_settings,
                        })
                        .await;
                }
            }
            CMD_SYN => {
                if !received_settings {
                    let _ = write_tx
                        .send(ServerWriteCmd::Frame {
                            cmd: CMD_ALERT,
                            stream_id: 0,
                            data: b"client did not send its settings".to_vec(),
                        })
                        .await;
                    break;
                }
                let sid = hdr.stream_id;
                if streams.contains_key(&sid) {
                    continue;
                }
                let (s_tx, s_rx) = mpsc::channel::<Bytes>(STREAM_RX_QUEUE);
                let datagram = Arc::new(AtomicBool::new(false));
                streams.insert(sid, ServerStreamSlot::new(s_tx, datagram.clone()));

                let s_write_tx = write_tx.clone();
                let s_streams = streams.clone();
                let s_closed = session_closed.clone();
                let s_ctx = ctx.clone();
                let s_ver = peer_version.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_anytls_stream(
                        sid, s_rx, s_write_tx, s_streams, s_closed, s_ver, s_ctx, datagram,
                    )
                    .await
                    {
                        debug!("AnyTLS stream {sid} ended: {e:#}");
                    }
                });
            }
            CMD_PSH => {
                if !payload.is_empty() {
                    dispatch_psh(
                        &streams,
                        &write_tx,
                        hdr.stream_id,
                        payload,
                        SLOW_UOT_STREAM_TIMEOUT,
                    )
                    .await;
                }
            }
            CMD_FIN => {
                // Removing the sender closes `s_rx` cleanly; per spec v0.0.10 do NOT echo `cmdFIN`.
                streams.remove(&hdr.stream_id);
            }
            CMD_WASTE | CMD_HEART_RESPONSE => {}
            CMD_HEART_REQUEST => {
                let _ = write_tx
                    .send(ServerWriteCmd::Frame {
                        cmd: CMD_HEART_RESPONSE,
                        stream_id: hdr.stream_id,
                        data: Vec::new(),
                    })
                    .await;
            }
            _ => {}
        }
    }

    session_closed.store(true, Ordering::Release);
    streams.clear();
    let _ = write_tx.try_send(ServerWriteCmd::Close);
    writer_task.abort();
    Ok(())
}

struct ServerStreamGuard {
    stream_id: u32,
    write_tx: mpsc::Sender<ServerWriteCmd>,
    streams: StreamMap,
    session_closed: Arc<AtomicBool>,
    fin_sent: AtomicBool,
}

impl ServerStreamGuard {
    fn close_stream(&self) {
        if self.fin_sent.swap(true, Ordering::AcqRel) {
            return;
        }
        // Only send `cmdFIN` if the remote peer did not already close this stream and the
        // session itself is still alive.
        let was_present = self.streams.remove(&self.stream_id).is_some();
        if was_present && !self.session_closed.load(Ordering::Acquire) {
            send_fin_reliably(&self.write_tx, self.stream_id);
        }
    }
}

impl Drop for ServerStreamGuard {
    fn drop(&mut self) {
        self.close_stream();
    }
}

type ServerReserveFuture = Pin<
    Box<
        dyn Future<
                Output = std::result::Result<
                    mpsc::OwnedPermit<ServerWriteCmd>,
                    mpsc::error::SendError<()>,
                >,
            > + Send,
    >,
>;

struct AnyTlsServerSend {
    guard: Arc<ServerStreamGuard>,
    reserve_fut: Option<ServerReserveFuture>,
}

impl AsyncWrite for AnyTlsServerSend {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.guard.session_closed.load(Ordering::Acquire)
            || !self.guard.streams.contains_key(&self.guard.stream_id)
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls stream closed",
            )));
        }

        let n = buf.len().min(MAX_PSH_PAYLOAD);
        if self.reserve_fut.is_none() {
            match self.guard.write_tx.clone().try_reserve_owned() {
                Ok(permit) => {
                    permit.send(ServerWriteCmd::Data {
                        stream_id: self.guard.stream_id,
                        data: Bytes::copy_from_slice(&buf[..n]),
                    });
                    return Poll::Ready(Ok(n));
                }
                Err(TrySendError::Full(_)) => {
                    let tx = self.guard.write_tx.clone();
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
                permit.send(ServerWriteCmd::Data {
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

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        // Server outbound `s2c` reached EOF: enqueue `cmdFIN` behind all queued `cmdPSH`
        // frames and remove the stream so `c2s` exits promptly without deadlocking.
        self.guard.close_stream();
        Poll::Ready(Ok(()))
    }
}

struct AnyTlsServerRecv {
    _guard: Arc<ServerStreamGuard>,
    rx: mpsc::Receiver<Bytes>,
    pending: Bytes,
}

impl AsyncRead for AnyTlsServerRecv {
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
        loop {
            match self.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(mut chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let take = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk.split_to(take));
                    if !chunk.is_empty() {
                        self.pending = chunk;
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

async fn send_synack(
    write_tx: &mpsc::Sender<ServerWriteCmd>,
    peer_version: &AtomicU8,
    stream_id: u32,
    err_msg: Option<&str>,
) {
    if peer_version.load(Ordering::Relaxed) >= 2 {
        let _ = write_tx
            .send(ServerWriteCmd::Frame {
                cmd: CMD_SYNACK,
                stream_id,
                data: err_msg.map(|s| s.as_bytes().to_vec()).unwrap_or_default(),
            })
            .await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_anytls_stream(
    stream_id: u32,
    rx: mpsc::Receiver<Bytes>,
    write_tx: mpsc::Sender<ServerWriteCmd>,
    streams: StreamMap,
    session_closed: Arc<AtomicBool>,
    peer_version: Arc<AtomicU8>,
    ctx: Arc<StreamContext>,
    datagram: Arc<AtomicBool>,
) -> Result<()> {
    let started = Instant::now();
    let guard = Arc::new(ServerStreamGuard {
        stream_id,
        write_tx: write_tx.clone(),
        streams,
        session_closed,
        fin_sent: AtomicBool::new(false),
    });
    let mut recv = AnyTlsServerRecv {
        _guard: guard.clone(),
        rx,
        pending: Bytes::new(),
    };
    let send = AnyTlsServerSend {
        guard,
        reserve_fut: None,
    };

    let target = TargetAddr::read_socks_addr(&mut recv)
        .await
        .context("read AnyTLS SocksAddr")?;

    if is_uot_v2_target(&target) || is_uot_v1_target(&target) {
        let is_v2 = is_uot_v2_target(&target);
        datagram.store(true, Ordering::Release);
        return handle_anytls_uot_stream(
            stream_id,
            is_v2,
            send,
            recv,
            &write_tx,
            &peer_version,
            ctx,
            #[cfg(test)]
            None,
        )
        .await;
    }

    let internal_panel_addr = ctx
        .panel_route
        .as_ref()
        .and_then(|route| route.resolve_target(&target));
    let is_internal_panel = internal_panel_addr.is_some();

    let host_port = target.to_host_port();
    let (host_name, port, was_ip) = match &target {
        TargetAddr::Domain(h, p) => (h.clone(), *p, false),
        TargetAddr::Ip(addr) => (addr.ip().to_string(), addr.port(), true),
    };
    let dial_addr = internal_panel_addr
        .map(TargetAddr::Ip)
        .unwrap_or_else(|| target.clone());

    let tcp = match dns::connect_tcp(&dial_addr, TCP_CONNECT_TIMEOUT).await {
        Ok(s) => {
            send_synack(&write_tx, &peer_version, stream_id, None).await;
            s
        }
        Err(e) => {
            let msg = format!("{e:#}");
            send_synack(&write_tx, &peer_version, stream_id, Some(&msg)).await;
            if !is_internal_panel {
                ctx.state.record_access(AccessLogRecord {
                    link_id: ctx.link_id.clone(),
                    link_name: ctx.link_name.clone(),
                    client_ip: ctx.client_ip.clone(),
                    proto: "TCP".to_string(),
                    root_domain: extract_root_domain(&host_name),
                    target: host_port,
                    tx_bytes: 0,
                    rx_bytes: 0,
                    duration_ms: started.elapsed().as_millis() as u64,
                    outcome: AccessOutcome::Error,
                });
            }
            return Err(e.into());
        }
    };

    splice_and_audit_tcp(
        send,
        recv,
        tcp,
        TcpAuditMeta {
            host_name,
            port,
            was_ip,
            is_internal_panel,
            started,
        },
        &ctx,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_anytls_uot_stream(
    stream_id: u32,
    is_v2: bool,
    mut send: AnyTlsServerSend,
    mut recv: AnyTlsServerRecv,
    write_tx: &mpsc::Sender<ServerWriteCmd>,
    peer_version: &AtomicU8,
    ctx: Arc<StreamContext>,
    #[cfg(test)] injected_recv_errors: Option<Arc<std::sync::atomic::AtomicU32>>,
) -> Result<()> {
    let req = if is_v2 {
        UotRequest::read_from(&mut recv)
            .await
            .context("read UoT v2 request")?
    } else {
        UotRequest {
            is_connect: false,
            destination: TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)),
        }
    };

    let (std_sock, dual_stack) = match bind_nat_socket() {
        Ok(pair) => pair,
        Err(e) => {
            let msg = format!("bind udp socket failed: {e}");
            send_synack(write_tx, peer_version, stream_id, Some(&msg)).await;
            return Err(e.into());
        }
    };
    let udp_sock = Arc::new(UdpSocket::from_std(std_sock)?);
    send_synack(write_tx, peer_version, stream_id, None).await;

    let is_connect = req.is_connect;
    let fixed_dst = req.destination;

    let rx_sock = udp_sock.clone();
    let rx_counters = ctx.counters.clone();
    let mut rx_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        let mut err_tracker = protocol::udp::RecvErrorTracker::new();
        loop {
            #[cfg(test)]
            if let Some(rem) = &injected_recv_errors
                && rem
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                    .is_ok()
            {
                let sim = io::Error::from(io::ErrorKind::ConnectionReset);
                match err_tracker.on_err(&sim) {
                    protocol::udp::RecvErrorAction::Continue => continue,
                    protocol::udp::RecvErrorAction::AbortSession => break,
                }
            }

            let (n, peer) = match rx_sock.recv_from(&mut buf).await {
                Ok(v) => {
                    err_tracker.on_ok();
                    v
                }
                Err(e) => match err_tracker.on_err(&e) {
                    protocol::udp::RecvErrorAction::Continue => continue,
                    protocol::udp::RecvErrorAction::AbortSession => {
                        warn!(
                            "AnyTLS UoT udp recv on stream {stream_id} exiting after {} error(s) ({e}); closing stream so client rebuilds",
                            err_tracker.streak().max(1)
                        );
                        break;
                    }
                },
            };
            let src = SocketAddr::new(peer.ip().to_canonical(), peer.port());
            rx_counters.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
            let Ok(encoded) = encode_uot_packet(is_connect, &TargetAddr::Ip(src), &buf[..n]) else {
                continue;
            };
            if send.write_all(&encoded).await.is_err() {
                break;
            }
        }
        // Unregister the logical stream and emit `cmdFIN` right away so the client stops
        // sending into a half-dead UoT stream and opens a fresh one on the next packet.
        send.guard.close_stream();
    });

    let mut rx_finished = false;
    let mut seen_targets: HashSet<String> = HashSet::new();
    loop {
        let pkt = tokio::select! {
            biased;
            _ = &mut rx_task => {
                rx_finished = true;
                break;
            }
            res = read_uot_packet(&mut recv, is_connect, &fixed_dst) => res,
        };
        let Ok((dst, payload)) = pkt else {
            break;
        };
        let (target_sock, host_str) = match &dst {
            TargetAddr::Ip(addr) => (*addr, addr.ip().to_string()),
            TargetAddr::Domain(host, port) => match dns::resolve(host, *port).await {
                Ok(addrs) => {
                    let Some(addr) = addrs.into_iter().find(|a| dual_stack || a.is_ipv4()) else {
                        continue;
                    };
                    (addr, host.clone())
                }
                Err(e) => {
                    debug!("AnyTLS UoT dns resolve {host}:{port} failed: {e}");
                    continue;
                }
            },
        };
        let send_addr = match target_sock {
            SocketAddr::V4(v4) if dual_stack => {
                SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port())
            }
            other => other,
        };
        // Non-blocking: a full socket buffer drops this datagram rather than stalling the
        // stream (and, through its full queue, the shared session reader).
        if let protocol::udp::TrySend::Sent(sent) =
            protocol::udp::try_send_to(&udp_sock, &payload, send_addr)
        {
            ctx.counters
                .tx_bytes
                .fetch_add(sent as u64, Ordering::Relaxed);
            let target_str = dst.to_host_port();
            if seen_targets.len() < 64 && seen_targets.insert(target_str.clone()) {
                ctx.state.record_access(AccessLogRecord {
                    link_id: ctx.link_id.clone(),
                    link_name: ctx.link_name.clone(),
                    client_ip: ctx.client_ip.clone(),
                    proto: "UDP".to_string(),
                    root_domain: extract_root_domain(&host_str),
                    target: target_str,
                    tx_bytes: sent as u64,
                    rx_bytes: 0,
                    duration_ms: 0,
                    outcome: AccessOutcome::Ok,
                });
            }
        }
    }

    if !rx_finished {
        rx_task.abort();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot(cap: usize, datagram: bool) -> (ServerStreamSlot, mpsc::Receiver<Bytes>) {
        let (tx, rx) = mpsc::channel(cap);
        (
            ServerStreamSlot::new(tx, Arc::new(AtomicBool::new(datagram))),
            rx,
        )
    }

    /// A UoT consumer that frees one slot just before each per-wait timeout must NOT keep
    /// stalling the shared reader: the stall budget is cumulative, so the stream is evicted
    /// after ~`timeout` of total saturation and the fast stream's waits stay bounded.
    #[tokio::test]
    async fn persistently_slow_uot_reader_is_evicted_by_cumulative_budget() {
        let streams: StreamMap = Arc::new(DashMap::new());
        let (write_tx, mut write_rx) = mpsc::channel::<ServerWriteCmd>(16);
        let (slow, mut slow_rx) = slot(4, true);
        let (fast, mut fast_rx) = slot(STREAM_RX_QUEUE, true);
        streams.insert(1, slow);
        streams.insert(2, fast);

        let timeout = Duration::from_millis(300);
        // Slow consumer: one item every 250ms (< per-wait timeout, so the old logic never
        // evicted it and every slow frame stalled the reader ~250ms).
        let slow_reader = tokio::spawn(async move {
            while slow_rx.recv().await.is_some() {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        });

        let started = Instant::now();
        let mut fast_waits = Vec::new();
        for _ in 0..40 {
            dispatch_psh(&streams, &write_tx, 1, Bytes::from_static(b"slow"), timeout).await;
            let t = Instant::now();
            dispatch_psh(&streams, &write_tx, 2, Bytes::from_static(b"fast"), timeout).await;
            fast_waits.push(t.elapsed());
        }
        let total = started.elapsed();

        assert!(
            !streams.contains_key(&1),
            "persistently slow UoT stream must be evicted"
        );
        assert!(streams.contains_key(&2));
        // Old behaviour: ~36 stalls x 250ms = ~9s. Now bounded by ~one stall budget.
        assert!(
            total < Duration::from_millis(900),
            "reader stalled {total:?} in total behind the slow stream"
        );
        assert!(fast_waits.iter().all(|w| *w < Duration::from_millis(50)));
        let mut fast_got = 0;
        while fast_rx.try_recv().is_ok() {
            fast_got += 1;
        }
        assert_eq!(fast_got, 40);
        assert!(matches!(
            write_rx.try_recv(),
            Ok(ServerWriteCmd::Frame {
                cmd: CMD_FIN,
                stream_id: 1,
                ..
            })
        ));
        slow_reader.abort();
    }

    /// A briefly bursty UoT consumer that catches up is not evicted: a frame accepted without
    /// waiting resets the saturation episode.
    #[tokio::test]
    async fn bursty_uot_reader_that_catches_up_is_kept() {
        let streams: StreamMap = Arc::new(DashMap::new());
        let (write_tx, _write_rx) = mpsc::channel::<ServerWriteCmd>(16);
        let (s, mut rx) = slot(2, true);
        streams.insert(5, s);
        let timeout = Duration::from_millis(200);
        for _ in 0..10 {
            // Fill, overflow once (short wait while the reader drains), then fully drain.
            let drain = async {
                tokio::time::sleep(Duration::from_millis(120)).await;
                while rx.try_recv().is_ok() {}
            };
            let feed = async {
                for _ in 0..3 {
                    dispatch_psh(&streams, &write_tx, 5, Bytes::from_static(b"x"), timeout).await;
                }
            };
            tokio::join!(drain, feed);
            while rx.try_recv().is_ok() {}
            dispatch_psh(&streams, &write_tx, 5, Bytes::from_static(b"ok"), timeout).await;
            while rx.try_recv().is_ok() {}
        }
        assert!(
            streams.contains_key(&5),
            "stream that keeps up must not be evicted"
        );
    }

    /// Upstream regression: a UoT stream whose consumer is stuck (DNS / UDP send) must not
    /// stall the shared reader; it is evicted with a cmdFIN while other streams keep flowing.
    #[tokio::test]
    async fn slow_uot_stream_does_not_block_other_upstream_streams() {
        let streams: StreamMap = Arc::new(DashMap::new());
        let (write_tx, mut write_rx) = mpsc::channel::<ServerWriteCmd>(4);
        let (slow, _slow_rx_never_read) = slot(STREAM_RX_QUEUE, true);
        let (fast, mut fast_rx) = slot(STREAM_RX_QUEUE, true);
        streams.insert(1, slow);
        streams.insert(2, fast);

        let timeout = Duration::from_millis(100);
        let started = Instant::now();
        // Way more frames than the slow stream's queue holds, interleaved with fast frames.
        for i in 0..(STREAM_RX_QUEUE * 3) {
            dispatch_psh(&streams, &write_tx, 1, Bytes::from_static(b"slow"), timeout).await;
            if i % 16 == 0 {
                dispatch_psh(&streams, &write_tx, 2, Bytes::from_static(b"fast"), timeout).await;
            }
        }
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "reader stalled for {:?}",
            started.elapsed()
        );
        assert!(!streams.contains_key(&1), "slow UoT stream must be evicted");
        assert!(streams.contains_key(&2), "fast stream must survive");
        let mut fast_got = 0;
        while fast_rx.try_recv().is_ok() {
            fast_got += 1;
        }
        assert_eq!(fast_got, (STREAM_RX_QUEUE * 3).div_ceil(16));
        match write_rx.try_recv() {
            Ok(ServerWriteCmd::Frame { cmd, stream_id, .. }) => {
                assert_eq!((cmd, stream_id), (CMD_FIN, 1));
            }
            _ => panic!("expected cmdFIN for the evicted stream"),
        }
    }

    /// Plain TCP streams keep backpressure (never evicted / never lose bytes).
    #[tokio::test]
    async fn tcp_stream_keeps_backpressure() {
        let streams: StreamMap = Arc::new(DashMap::new());
        let (write_tx, _write_rx) = mpsc::channel::<ServerWriteCmd>(4);
        let (tcp, mut rx) = slot(1, false);
        streams.insert(7, tcp);
        dispatch_psh(
            &streams,
            &write_tx,
            7,
            Bytes::from_static(b"a"),
            Duration::from_millis(10),
        )
        .await;
        let blocked = tokio::time::timeout(
            Duration::from_millis(200),
            dispatch_psh(
                &streams,
                &write_tx,
                7,
                Bytes::from_static(b"b"),
                Duration::from_millis(10),
            ),
        )
        .await;
        assert!(
            blocked.is_err(),
            "TCP stream must apply backpressure, not drop"
        );
        assert!(streams.contains_key(&7));
        assert_eq!(rx.recv().await.unwrap(), Bytes::from_static(b"a"));
    }

    /// cmdFIN is never lost even when the session write queue is momentarily full.
    #[tokio::test]
    async fn fin_is_delivered_when_write_queue_is_full() {
        let (write_tx, mut write_rx) = mpsc::channel::<ServerWriteCmd>(1);
        write_tx
            .try_send(ServerWriteCmd::Data {
                stream_id: 9,
                data: Bytes::from_static(b"x"),
            })
            .unwrap();
        send_fin_reliably(&write_tx, 3);
        assert!(matches!(
            write_rx.recv().await,
            Some(ServerWriteCmd::Data { .. })
        ));
        match tokio::time::timeout(Duration::from_secs(1), write_rx.recv()).await {
            Ok(Some(ServerWriteCmd::Frame { cmd, stream_id, .. })) => {
                assert_eq!((cmd, stream_id), (CMD_FIN, 3));
            }
            _ => panic!("cmdFIN was dropped"),
        }
    }

    /// When a UoT UDP receive task exits on sustained consecutive errors (`AbortSession`),
    /// the outer upstream loop must NOT keep reading/sending into a deaf socket: it must exit
    /// promptly, remove `stream_id` from `streams`, and emit `cmdFIN` so the client rebuilds.
    #[tokio::test]
    async fn uot_recv_abort_stops_upstream_loop_and_emits_fin() {
        let data_path = std::env::temp_dir().join(format!(
            "game-accel-anytls-uot-abort-{}.json",
            crate::store::generate_random_str(8)
        ));
        let (state, _) = AppState::load_or_init(crate::store::InitParams {
            data_path: data_path.clone(),
            seed_token: "uot-abort-tok".to_string(),
            public_host: "127.0.0.1".to_string(),
            udp_port: 0,
            tcp_port: None,
            sni: "localhost".to_string(),
            insecure: true,
            initial_panel_pass: Some("testpass123".to_string()),
        })
        .unwrap();
        let ticket = state.authenticate_token("uot-abort-tok").unwrap();
        let ctx = Arc::new(StreamContext {
            counters: ticket.counters,
            state,
            link_id: ticket.link_id,
            link_name: ticket.link_name,
            client_ip: "127.0.0.1".to_string(),
            panel_route: None,
        });

        let stream_id = 11u32;
        let streams: StreamMap = Arc::new(DashMap::new());
        let (stream_tx, stream_rx) = mpsc::channel::<Bytes>(32);
        streams.insert(
            stream_id,
            ServerStreamSlot::new(stream_tx.clone(), Arc::new(AtomicBool::new(true))),
        );
        let (write_tx, mut write_rx) = mpsc::channel::<ServerWriteCmd>(32);
        let session_closed = Arc::new(AtomicBool::new(false));
        let peer_version = AtomicU8::new(2);
        let guard = Arc::new(ServerStreamGuard {
            stream_id,
            write_tx: write_tx.clone(),
            streams: streams.clone(),
            session_closed,
            fin_sent: AtomicBool::new(false),
        });
        let recv = AnyTlsServerRecv {
            _guard: guard.clone(),
            rx: stream_rx,
            pending: Bytes::new(),
        };
        let send = AnyTlsServerSend {
            guard,
            reserve_fut: None,
        };

        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            while let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], peer).await;
            }
        });

        let injected = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let injected_bg = injected.clone();
        let wt = write_tx.clone();
        let uot_task = tokio::spawn(async move {
            handle_anytls_uot_stream(
                stream_id,
                true,
                send,
                recv,
                &wt,
                &peer_version,
                ctx,
                Some(injected_bg),
            )
            .await
        });

        // 1. Normal UoT v2 request + echo packet succeeds.
        let req = UotRequest {
            is_connect: false,
            destination: TargetAddr::Ip("0.0.0.0:0".parse().unwrap()),
        };
        let mut init_bytes = req.encode().unwrap().to_vec();
        init_bytes.extend_from_slice(
            &encode_uot_packet(false, &TargetAddr::Ip(echo_addr), b"ok").unwrap(),
        );
        stream_tx.send(Bytes::from(init_bytes)).await.unwrap();

        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), write_rx.recv()).await,
            Ok(Some(ServerWriteCmd::Frame {
                cmd: CMD_SYNACK,
                stream_id: 11,
                ..
            }))
        ));
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), write_rx.recv()).await,
            Ok(Some(ServerWriteCmd::Data { stream_id: 11, .. }))
        ));

        // 2. Inject sustained recv errors while keeping `stream_tx` open (client has not sent FIN).
        injected.store(
            protocol::udp::MAX_CONSECUTIVE_RECV_ERRORS,
            Ordering::Release,
        );
        stream_tx
            .send(encode_uot_packet(false, &TargetAddr::Ip(echo_addr), b"wake-rx").unwrap())
            .await
            .unwrap();

        let exited = tokio::time::timeout(Duration::from_secs(1), uot_task)
            .await
            .expect("outer UoT upstream loop must terminate when rx_task aborts");
        assert!(exited.unwrap().is_ok());
        assert!(
            !streams.contains_key(&stream_id),
            "aborted UoT stream must be removed from streams map"
        );

        let mut saw_fin = false;
        while let Ok(Some(cmd)) =
            tokio::time::timeout(Duration::from_millis(200), write_rx.recv()).await
        {
            if matches!(
                cmd,
                ServerWriteCmd::Frame {
                    cmd: CMD_FIN,
                    stream_id: 11,
                    ..
                }
            ) {
                saw_fin = true;
                break;
            }
        }
        assert!(saw_fin, "UoT rx abort must emit cmdFIN for the stream");

        echo_task.abort();
        let _ = std::fs::remove_file(&data_path);
    }
}
