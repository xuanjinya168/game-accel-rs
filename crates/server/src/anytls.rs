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

    let streams: Arc<DashMap<u32, mpsc::Sender<Bytes>>> = Arc::new(DashMap::new());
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
                streams.insert(sid, s_tx);

                let s_write_tx = write_tx.clone();
                let s_streams = streams.clone();
                let s_closed = session_closed.clone();
                let s_ctx = ctx.clone();
                let s_ver = peer_version.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_anytls_stream(
                        sid, s_rx, s_write_tx, s_streams, s_closed, s_ver, s_ctx,
                    )
                    .await
                    {
                        debug!("AnyTLS stream {sid} ended: {e:#}");
                    }
                });
            }
            CMD_PSH => {
                if !payload.is_empty()
                    && let Some(tx) = streams.get(&hdr.stream_id).map(|e| e.clone())
                {
                    let _ = tx.send(payload).await;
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
    streams: Arc<DashMap<u32, mpsc::Sender<Bytes>>>,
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
            let _ = self.write_tx.try_send(ServerWriteCmd::Frame {
                cmd: CMD_FIN,
                stream_id: self.stream_id,
                data: Vec::new(),
            });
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

async fn handle_anytls_stream(
    stream_id: u32,
    rx: mpsc::Receiver<Bytes>,
    write_tx: mpsc::Sender<ServerWriteCmd>,
    streams: Arc<DashMap<u32, mpsc::Sender<Bytes>>>,
    session_closed: Arc<AtomicBool>,
    peer_version: Arc<AtomicU8>,
    ctx: Arc<StreamContext>,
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
        return handle_anytls_uot_stream(
            stream_id,
            is_v2,
            send,
            recv,
            &write_tx,
            &peer_version,
            ctx,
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

async fn handle_anytls_uot_stream(
    stream_id: u32,
    is_v2: bool,
    mut send: AnyTlsServerSend,
    mut recv: AnyTlsServerRecv,
    write_tx: &mpsc::Sender<ServerWriteCmd>,
    peer_version: &AtomicU8,
    ctx: Arc<StreamContext>,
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
    let rx_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        while let Ok((n, peer)) = rx_sock.recv_from(&mut buf).await {
            let src = SocketAddr::new(peer.ip().to_canonical(), peer.port());
            rx_counters.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
            let Ok(encoded) = encode_uot_packet(is_connect, &TargetAddr::Ip(src), &buf[..n]) else {
                continue;
            };
            if send.write_all(&encoded).await.is_err() {
                break;
            }
        }
    });

    let mut seen_targets: HashSet<String> = HashSet::new();
    while let Ok((dst, payload)) = read_uot_packet(&mut recv, is_connect, &fixed_dst).await {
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
        if let Ok(sent) = udp_sock.send_to(&payload, send_addr).await {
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

    rx_task.abort();
    Ok(())
}
