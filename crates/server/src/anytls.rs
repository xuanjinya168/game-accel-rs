//! 原生 AnyTLS v2 服务端监听。和 QUIC（`gacl://` 加 `hysteria2://`）监听共用同一份
//! TLS 证书、用户令牌、流量计数、配额和到期踢人、访问日志，以及只走隧道的 Web 管理面板。
//! 非 AnyTLS 连接（浏览器、主动探测）会无缝转到 `--tcp-fallback`
//!（例如本地 Nginx 静态博客），或直接由 `--masquerade-dir` 提供。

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
    PROTOCOL_VERSION, PaddingFactory, UotRequest, append_frame, decode_string_map, encode_frame,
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
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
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
/// 一条数据报（UoT）流在队列持续饱和时，最多能让共享会话读端付出的队头预算。
/// 这样卡在 DNS 或 UDP 上的 UoT 流（或每次超时前刚好腾出一个槽的消费者）
/// 不会一直拖住同一条 TLS 会话上复用的其他游戏流或心跳帧。
const SLOW_UOT_STREAM_TIMEOUT: Duration = Duration::from_secs(1);

/// 服务端 AnyTLS 会话里，按流登记的一项。
#[derive(Clone)]
struct ServerStreamSlot {
    tx: mpsc::Sender<Bytes>,
    /// 一旦确认这条流是 UoT（数据报语义）就置上：这种流会被踢掉，
    /// 而不是对整个会话施加队头反压。普通 TCP 流保持原来的反压
    /// （在那里丢字节会破坏字节流）。
    datagram: Arc<AtomicBool>,
    /// 当前这次饱和里，这条流的队列第一次被发现是满的时刻。
    /// 只有一帧不用等待就被收下时才清掉，这样停顿预算在多次等待之间是累计的，
    /// 而不是每一帧都重新开始。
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

/// 入队 `cmdFIN` 且绝不丢掉：快路径用 `try_send`；写队列满了就起一个很小的任务等空位
/// （会话写端消失后它自己会结束）。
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

/// 把共享会话读端收到的一帧入站 `cmdPSH` 载荷交给对应的流。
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
    pub(crate) shutdown_rx: watch::Receiver<bool>,
}

pub(crate) async fn run_anytls_server(mut opts: AnyTlsServerOptions) -> Result<()> {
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
        let (tcp, remote) = tokio::select! {
            biased;
            _ = async {
                loop {
                    if *opts.shutdown_rx.borrow() {
                        break;
                    }
                    if opts.shutdown_rx.changed().await.is_err() {
                        break;
                    }
                }
            } => {
                info!("AnyTLS TCP server shutting down");
                break Ok(());
            }
            res = listener.accept() => res?,
        };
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

    // 读初始认证头（32 字节 SHA-256 加 2 字节的 padding0 长度）。
    // 一看到明确的 HTTP 请求，或遇到 EOF、超时，就提前停并立刻回退。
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

/// `tls.shutdown()` 之后、丢掉 `TcpStream` 之前，短暂排空客户端已经排好的字节，
/// 这样 `SO_RCVBUF` 非空时，操作系统 TCP 栈不会把我们发出的 `CMD_ALERT` 或 HTTP 404
/// 换成中止性的 `RST`（`WSAECONNABORTED` / `ECONNRESET`）。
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
}

/// 只在两端都停止传输时回收会话。计时器到期才检查最近的进展，避免每帧重设计时器。
struct SessionActivity {
    start: Instant,
    last_ms: AtomicU64,
}

impl SessionActivity {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            last_ms: AtomicU64::new(0),
        }
    }

    fn mark(&self) {
        self.last_ms
            .store(self.start.elapsed().as_millis() as u64, Ordering::Relaxed);
    }

    async fn wait_idle(&self, idle: Duration) {
        loop {
            let last = Duration::from_millis(self.last_ms.load(Ordering::Relaxed));
            let quiet = self.start.elapsed().saturating_sub(last);
            if quiet >= idle {
                return;
            }
            tokio::time::sleep(idle - quiet).await;
        }
    }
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
    let activity = SessionActivity::new();
    let writer = async {
        let mut batch = Vec::with_capacity(SERVER_WRITE_BATCH_BYTES);
        let append_cmd = |out: &mut Vec<u8>, cmd: ServerWriteCmd| match cmd {
            ServerWriteCmd::Frame {
                cmd,
                stream_id,
                data,
            } => {
                if let Err(error) = append_frame(out, cmd, stream_id, &data) {
                    warn!(%error, "AnyTLS 控制帧编码失败");
                }
            }
            ServerWriteCmd::Data { stream_id, data } => {
                for chunk in data.chunks(MAX_PSH_PAYLOAD) {
                    if let Err(error) = append_frame(out, CMD_PSH, stream_id, chunk) {
                        warn!(%error, "AnyTLS 数据帧编码失败");
                    }
                }
            }
        };

        while let Some(first_cmd) = write_rx.recv().await {
            batch.clear();
            append_cmd(&mut batch, first_cmd);
            let mut count = 1usize;
            while batch.len() < SERVER_WRITE_BATCH_BYTES && count < SERVER_WRITE_BATCH_MAX_CMDS {
                match write_rx.try_recv() {
                    Ok(next) => {
                        append_cmd(&mut batch, next);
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
            if !batch.is_empty() {
                activity.mark();
            }
        }
    };

    let streams: StreamMap = Arc::new(DashMap::new());
    let read = receive_session_frames(
        &mut reader,
        &write_tx,
        &streams,
        &session_closed,
        &ctx,
        &padding,
        &activity,
    );
    // 即便某个 TCP 消费者阻塞了分发，写端退出和主动断开仍必须立即生效。
    tokio::select! {
        biased;
        _ = kick_rx.wait_for(|kicked| *kicked) => info!("AnyTLS session kicked for link '{}'", ctx.link_name),
        _ = writer => debug!("AnyTLS writer ended"),
        _ = activity.wait_idle(SESSION_IDLE_TIMEOUT) => debug!("AnyTLS session idle timeout"),
        _ = read => {}
    }
    session_closed.store(true, Ordering::Release);
    streams.clear();
    Ok(())
}

async fn receive_session_frames(
    reader: &mut (impl AsyncRead + Unpin),
    write_tx: &mpsc::Sender<ServerWriteCmd>,
    streams: &StreamMap,
    session_closed: &Arc<AtomicBool>,
    ctx: &Arc<StreamContext>,
    padding: &PaddingFactory,
    activity: &SessionActivity,
) {
    let peer_version = Arc::new(AtomicU8::new(1));
    let mut received_settings = false;
    let mut tasks = tokio::task::JoinSet::new();

    loop {
        let (hdr, payload) = match read_frame(reader).await {
            Ok(frame) => frame,
            Err(e) => {
                debug!("AnyTLS session read ended: {e}");
                break;
            }
        };
        activity.mark();
        while let Some(result) = tasks.try_join_next() {
            if let Err(error) = result {
                warn!("AnyTLS stream task failed: {error}");
            }
        }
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
                tasks.spawn(async move {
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
                        streams,
                        write_tx,
                        hdr.stream_id,
                        payload,
                        SLOW_UOT_STREAM_TIMEOUT,
                    )
                    .await;
                }
            }
            CMD_FIN => {
                // 拿掉发送端会干净地关掉 `s_rx`；按 v0.0.10 规范，不要回显 `cmdFIN`。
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
        // 只有远端还没关掉这条流、而且会话本身还活着时，才发送 `cmdFIN`。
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
        // 服务端出站 `s2c` 遇到 EOF：把 `cmdFIN` 排在所有已排队的 `cmdPSH` 后面，
        // 并拿掉这条流，让 `c2s` 及时退出，不会死锁。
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
    send: AnyTlsServerSend,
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
    let udp_sock = UdpSocket::from_std(std_sock)?;
    send_synack(write_tx, peer_version, stream_id, None).await;

    let is_connect = req.is_connect;
    let fixed_dst = req.destination;

    let download = async {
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

            let (n, peer) = match udp_sock.recv_from(&mut buf).await {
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
            ctx.counters.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
            let Ok(encoded) = encode_uot_packet(is_connect, &TargetAddr::Ip(src), &buf[..n]) else {
                continue;
            };
            let Ok(permit) = write_tx.reserve().await else {
                break;
            };
            if send.guard.session_closed.load(Ordering::Acquire)
                || !send.guard.streams.contains_key(&stream_id)
            {
                break;
            }
            permit.send(ServerWriteCmd::Data {
                stream_id,
                data: encoded,
            });
        }
        // 立刻注销这条逻辑流并发出 `cmdFIN`，让客户端停止往半死的 UoT 流里发送，
        // 下一个包再开一条新的。
        send.guard.close_stream();
    };

    let upload = async {
        let mut seen_targets = HashSet::new();
        while let Ok((dst, payload)) = read_uot_packet(&mut recv, is_connect, &fixed_dst).await {
            let target_sock = match &dst {
                TargetAddr::Ip(addr) => *addr,
                TargetAddr::Domain(host, port) => match dns::resolve(host, *port).await {
                    Ok(addrs) => {
                        let Some(addr) = addrs.into_iter().find(|a| dual_stack || a.is_ipv4())
                        else {
                            continue;
                        };
                        addr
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
            // 不阻塞：套接字缓冲满了就丢掉这个数据报，而不是堵住这条流
            // （再通过它满的队列堵住共享会话读端）。
            if let protocol::udp::TrySend::Sent(sent) =
                protocol::udp::try_send_to(&udp_sock, &payload, send_addr)
            {
                ctx.counters
                    .tx_bytes
                    .fetch_add(sent as u64, Ordering::Relaxed);
                if ctx.state.is_access_log_enabled()
                    && seen_targets.len() < 64
                    && !seen_targets.contains(&dst)
                {
                    let target_str = dst.to_host_port();
                    let host_str = match &dst {
                        TargetAddr::Ip(addr) => addr.ip().to_string(),
                        TargetAddr::Domain(host, _) => host.clone(),
                    };
                    seen_targets.insert(dst);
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
    };
    tokio::select! {
        _ = download => {}
        _ = upload => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn outbound_progress_extends_session_idle_deadline() {
        let activity = SessionActivity::new();
        let idle = Duration::from_millis(160);
        let deadline = activity.wait_idle(idle);
        tokio::pin!(deadline);
        for _ in 0..4 {
            assert!(
                tokio::time::timeout(Duration::from_millis(60), &mut deadline)
                    .await
                    .is_err()
            );
            activity.mark();
        }
        let last = Instant::now();
        tokio::time::timeout(Duration::from_secs(1), deadline)
            .await
            .unwrap();
        assert!(last.elapsed() >= Duration::from_millis(145));
    }

    fn slot(cap: usize, datagram: bool) -> (ServerStreamSlot, mpsc::Receiver<Bytes>) {
        let (tx, rx) = mpsc::channel(cap);
        (
            ServerStreamSlot::new(tx, Arc::new(AtomicBool::new(datagram))),
            rx,
        )
    }

    /// UoT 消费者若在每次单次等待超时前刚好腾出一个槽，不得继续拖住共享读端：
    /// 停顿预算是累计的，所以这条流会在总饱和大约达到 `timeout` 后被踢掉，
    /// 快流的等待仍然有界。
    #[tokio::test]
    async fn persistently_slow_uot_reader_is_evicted_by_cumulative_budget() {
        let streams: StreamMap = Arc::new(DashMap::new());
        let (write_tx, mut write_rx) = mpsc::channel::<ServerWriteCmd>(16);
        let (slow, mut slow_rx) = slot(4, true);
        let (fast, mut fast_rx) = slot(STREAM_RX_QUEUE, true);
        streams.insert(1, slow);
        streams.insert(2, fast);

        let timeout = Duration::from_millis(300);
        // 慢消费者：每 250 毫秒一项（短于单次等待超时，所以旧逻辑永远不会踢它，
        // 每一帧慢数据都会让读端停大约 250 毫秒）。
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
        // 旧行为：大约 36 次停顿乘 250 毫秒，约 9 秒。现在被大约一次停顿预算限制住。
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

    /// 短暂突发、随后跟上的 UoT 消费者不会被踢掉：有一帧不用等待就被收下，就会重置这次饱和。
    #[tokio::test]
    async fn bursty_uot_reader_that_catches_up_is_kept() {
        let streams: StreamMap = Arc::new(DashMap::new());
        let (write_tx, _write_rx) = mpsc::channel::<ServerWriteCmd>(16);
        let (s, mut rx) = slot(2, true);
        streams.insert(5, s);
        let timeout = Duration::from_millis(200);
        for _ in 0..10 {
            // 先填满，溢出一次（读端排空时短等），然后再全部排空。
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

    /// 上游回归：消费者卡住的 UoT 流（DNS 或 UDP 发送）不得拖住共享读端；
    /// 它会被踢掉并带上 cmdFIN，其他流继续走。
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
        // 帧数远多于慢流队列能装下的，并且和快流的帧交错。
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

    /// 普通 TCP 流保持反压（从不被踢，也从不丢字节）。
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

    /// 即使会话写队列暂时满了，cmdFIN 也绝不会丢。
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

    /// UoT 的 UDP 接收任务因持续连续错误退出（`AbortSession`）时，
    /// 外层上游循环不得继续对一只听不见的套接字读和发：它必须及时退出，
    /// 从 `streams` 里拿掉 `stream_id`，并发出 `cmdFIN`，让客户端重建。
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

        // 1. 正常的 UoT v2 请求加回显包能够成功。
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

        // 2. 注入持续的接收错误，同时保持 `stream_tx` 开着（客户端还没发 FIN）。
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
