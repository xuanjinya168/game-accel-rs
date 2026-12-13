use super::stream::{AnyTlsRecvHalf, AnyTlsSendHalf, StreamGuard};
use crate::error::ConnectError;
use anyhow::{Context, Result, bail};
use bytes::{Bytes, BytesMut};
use dashmap::DashMap;
use protocol::anytls::{
    CMD_ALERT, CMD_FIN, CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_PSH, CMD_SERVER_SETTINGS,
    CMD_SETTINGS, CMD_SYN, CMD_SYNACK, CMD_UPDATE_PADDING_SCHEME, CMD_WASTE, FrameHeader,
    MAX_PSH_PAYLOAD, PROTOCOL_VERSION, PaddingFactory, PaddingShaper, append_frame,
    decode_string_map, encode_auth_header, encode_string_map, read_frame,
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
/// 共享的多路复用会话（UoT）上，某一条流的 128 槽队列满了之后，读端最多再等这么久，
/// 然后只踢掉这一条流。加上上限之后，一个卡住的消费者不可能把同一条 TLS 会话上
/// 其他所有 UDP/DNS 流一起冻住。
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
    /// 当前这次接收队列饱和从什么时候开始（有事件不用等就收下时清掉）；
    /// 限制一条慢流能造成的总停顿。
    congested_since: Mutex<Option<Instant>>,
}

/// 丢弃时关掉会话，除非已经解除武装。用在持有一条刚拨通的会话去做 `await`、
/// 而这次等待可能被取消的地方（探测竞速、连接超时）。后台读写任务各自持有 `Arc`，
/// 不这样的话套接字会一直开到对端放弃。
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

    /// 保持会话开着，并把它交回去。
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
    /// 认证完成前，对端明确发来了非 AnyTLS 的字节（例如密码哈希被拒绝后，
    /// HTTP/1.1 回退响应里的 `'H'`）。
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
    // 认证前：先看第 1 个命令字节，再按 `hdr.length` 去读载荷。
    // - 立刻 EOF 或被重置，得到 `Io(e)`（网络或服务端断开，备用 IP 上可以重试）。
    // - 命令字节超出范围（例如 `"HTTP/1.1 404..."` 里的 `0x48` `'H'`）说明对端
    //   立刻说了非 AnyTLS 的回退，而不是把 `"1."` 误读成一帧 12590 字节。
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

#[derive(Clone, Copy)]
struct DialTimeouts {
    tcp: Duration,
    tls: Duration,
    auth: Duration,
}

async fn connect_and_auth_tls(
    server_addr: SocketAddr,
    server_name: ServerName<'static>,
    token: &str,
    tls_config: Arc<rustls::ClientConfig>,
    padding: &RwLock<PaddingFactory>,
    timeouts: DialTimeouts,
) -> Result<(tokio_rustls::client::TlsStream<TcpStream>, String)> {
    let tcp = tokio::time::timeout(
        timeouts.tcp,
        crate::direct::connect_tcp_bypassing_tun(server_addr),
    )
    .await
    .with_context(|| format!("TCP 连接 {server_addr} 超时"))?
    .with_context(|| format!("TCP 连接 {server_addr} 失败"))?;
    let _ = tcp.set_nodelay(true);
    configure_tcp_keepalive(&tcp);

    let connector = TlsConnector::from(tls_config);
    let mut tls = tokio::time::timeout(timeouts.tls, connector.connect(server_name, tcp))
        .await
        .context("AnyTLS TLS 握手超时")?
        .context("AnyTLS TLS 握手失败")?;

    let (pad0_len, pad_md5) = {
        let pf = padding.read().unwrap_or_else(|e| e.into_inner());
        (pf.padding0_len(), pf.md5.clone())
    };
    let auth_hdr = encode_auth_header(token, pad0_len);
    tokio::time::timeout(timeouts.auth, async {
        tls.write_all(&auth_hdr)
            .await
            .context("发送 AnyTLS 认证头失败")?;
        tls.flush().await.context("刷新 AnyTLS 认证头失败")
    })
    .await
    .context("发送 AnyTLS 认证头超时")??;

    Ok((tls, pad_md5))
}

fn encode_write_cmd(out: &mut Vec<u8>, shaper: &mut PaddingShaper, cmd: WriteCmd) -> bool {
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
            if let Err(e) = append_frame(out, cmd, stream_id, &data) {
                warn!("anytls encode control frame failed: {e:#}");
            }
            false
        }
        WriteCmd::Data { stream_id, data } => {
            for chunk in data.chunks(MAX_PSH_PAYLOAD) {
                if let Err(e) = append_frame(out, CMD_PSH, stream_id, chunk) {
                    warn!("anytls encode data frame failed: {e:#}");
                }
            }
            false
        }
        WriteCmd::Close => true,
    }
}

/// 写任务拥有 TLS 写半边和有状态的 PaddingShaper。
/// 空闲时以及堵在套接字写里时都盯着 `closed_rx`，这样即使 `close()` 时 `write_tx`
/// 是满的、`WriteCmd::Close` 没能入队，`session.close()` 也总能结束这个任务并释放操作系统套接字。
fn spawn_writer_task(
    writer_sess: Arc<AnyTlsSession>,
    writer_padding: Arc<RwLock<PaddingFactory>>,
    mut tls_write: tokio::io::WriteHalf<tokio_rustls::client::TlsStream<TcpStream>>,
    mut write_rx: mpsc::Receiver<WriteCmd>,
    start_buffering: bool,
) {
    let mut writer_closed = writer_sess.closed_rx.clone();
    tokio::spawn(async move {
        let mut shaper = PaddingShaper::new(true);
        shaper.set_buffering(start_buffering);
        let mut wire = Vec::with_capacity(CLIENT_WRITE_BATCH_BYTES);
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
            let mut should_close = encode_write_cmd(&mut wire, &mut shaper, first_cmd);
            let mut count = 1usize;

            // 只在最初的 PaddingShaper 阶段结束之后才合并排队的帧，
            // 会话启动期间仍按包精确整形 TLS 记录。
            while !should_close
                && !shaper.is_shaping()
                && wire.len() < CLIENT_WRITE_BATCH_BYTES
                && count < CLIENT_WRITE_BATCH_MAX_CMDS
            {
                match write_rx.try_recv() {
                    Ok(next) => {
                        should_close = encode_write_cmd(&mut wire, &mut shaper, next);
                        count += 1;
                    }
                    Err(_) => break,
                }
            }

            if !wire.is_empty() {
                let records = shaper.is_shaping().then(|| {
                    let pf = writer_padding.read().unwrap_or_else(|e| e.into_inner());
                    shaper.shape_write(&wire, &pf)
                });
                let write_res = tokio::select! {
                    biased;
                    _ = writer_closed.changed() => None,
                    r = async {
                        if let Some(records) = records {
                            for rec in records {
                                tls_write.write_all(&rec).await?;
                                tls_write.flush().await?;
                            }
                        } else {
                            // 初始整形完成后直接借用批次，省去每批整块内存复制。
                            tls_write.write_all(&wire).await?;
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
                        // 给 `reader_task` 一小段时间，去消化 `tls_read` 里已经躺着的
                        // `CMD_ALERT` 或 HTTP 回退字节，然后再触发 `closed_rx`
                        //（那会取消 `reader_task`）。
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
}

/// 读任务拥有 TLS 读半边，并分发入站的 AnyTLS 帧。
/// 同时等 `closed_rx`，这样 `session.close()` 会立刻丢掉 `tls_read`，
/// 而不是在远端 FIN 被 NAT 弄丢时泄漏一只僵尸的已建立 TCP 套接字。
fn spawn_reader_task(
    reader_sess: Arc<AnyTlsSession>,
    reader_padding: Arc<RwLock<PaddingFactory>>,
    mut tls_read: tokio::io::ReadHalf<tokio_rustls::client::TlsStream<TcpStream>>,
    server_settings_tx: watch::Sender<Option<u8>>,
) {
    let mut reader_closed = reader_sess.closed_rx.clone();
    tokio::spawn(async move {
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
            if !reader_sess
                .dispatch_server_frame(hdr, payload, &reader_padding, &server_settings_tx)
                .await
            {
                break;
            }
        }
        reader_sess.close();
    });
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
    /// 只有对端发来明确拒绝证据时才填上（`CMD_ALERT`，或认证完成前的非 AnyTLS 回退响应）。
    auth_rejected: Mutex<Option<String>>,
    /// `close()` 之前，读写端观察到的第一个底层传输 I/O 错误。
    disconnect_reason: Mutex<Option<String>>,
    /// 收到任意一帧合法的 AnyTLS v2 服务端帧（`cmdServerSettings` 或 `cmdHeartResponse`）后设为 `true`。
    verified_peer: AtomicBool,
    pub(super) idle_pool: Option<IdlePool>,
    all_sessions: Option<AllSessions>,
    /// 共享的多路复用会话（例如承载全部 UDP/DNS 流的 UoT 会话）：
    /// 某条流的接收队列满的时间超过 `SLOW_STREAM_SEND_TIMEOUT` 就被踢掉，
    /// 而不是让读端（以及因此所有其他流）无限期堵住。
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
        let (tls, pad_md5) = connect_and_auth_tls(
            server_addr,
            server_name,
            token,
            tls_config,
            &padding,
            DialTimeouts {
                tcp: tcp_timeout,
                tls: tls_timeout,
                auth: auth_timeout,
            },
        )
        .await?;

        let (tls_read, tls_write) = tokio::io::split(tls);
        let (write_tx, write_rx) = mpsc::channel::<WriteCmd>(SESSION_TX_QUEUE);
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

        spawn_writer_task(
            session.clone(),
            padding.clone(),
            tls_write,
            write_rx,
            start_buffering,
        );
        spawn_reader_task(session.clone(), padding, tls_read, server_settings_tx);

        // 协议要求：每个新的客户端会话必须先发 `cmdSettings`。
        // 有保护：这次 `await` 被取消时，刚拉起来的任务不能把套接字留着。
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
            .map_err(|_| {
                guard
                    .session()
                    .closed_session_error("发送 AnyTLS cmdSettings 失败")
            })?;

        Ok(guard.disarm())
    }

    async fn dispatch_server_frame(
        &self,
        hdr: FrameHeader,
        payload: Bytes,
        reader_padding: &Arc<RwLock<PaddingFactory>>,
        server_settings_tx: &watch::Sender<Option<u8>>,
    ) -> bool {
        match hdr.cmd {
            CMD_PSH => {
                if !payload.is_empty()
                    && let Some(slot) = self.streams.get(&hdr.stream_id).map(|e| e.clone())
                {
                    self.deliver(hdr.stream_id, &slot, StreamEvent::Data(payload))
                        .await;
                }
            }
            CMD_SYNACK => {
                if let Some(slot) = self.streams.get(&hdr.stream_id).map(|e| e.clone()) {
                    if let Some(notify) = slot
                        .synack_notify
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .take()
                    {
                        let _ = notify.send(());
                    }
                    if payload.is_empty() {
                        self.deliver(hdr.stream_id, &slot, StreamEvent::SynAckOk)
                            .await;
                    } else {
                        let msg = String::from_utf8_lossy(&payload).into_owned();
                        self.streams.remove(&hdr.stream_id);
                        self.deliver(hdr.stream_id, &slot, StreamEvent::SynAckErr(msg))
                            .await;
                    }
                }
            }
            CMD_FIN => {
                if let Some((_, slot)) = self.streams.remove(&hdr.stream_id) {
                    // FIN 上绝不等待：队列满了就丢掉我们最后的 `Sender`（那个槽），
                    // 通道关闭后，接收方把已排队的数据排空就会看到 EOF。
                    let _ = slot.tx.try_send(StreamEvent::Eof);
                }
            }
            CMD_WASTE => {}
            CMD_SERVER_SETTINGS => {
                self.verified_peer.store(true, Ordering::Relaxed);
                let map = decode_string_map(&payload);
                if let Some(v) = map.get("v").and_then(|s| s.parse::<u8>().ok()) {
                    self.peer_version.store(v, Ordering::Relaxed);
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
                *self.auth_rejected.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(format!("服务端拒绝连接: {msg}"));
                return false;
            }
            CMD_HEART_REQUEST => {
                let _ = self.write_tx.try_send(WriteCmd::Control {
                    cmd: CMD_HEART_RESPONSE,
                    stream_id: hdr.stream_id,
                    data: Vec::new(),
                    set_buffering: None,
                });
            }
            CMD_HEART_RESPONSE => {
                self.verified_peer.store(true, Ordering::Relaxed);
                if let Some((_, tx)) = self.heart_waiters.remove(&hdr.stream_id) {
                    let _ = tx.send(Instant::now());
                }
            }
            other => {
                if !self.verified_peer.load(Ordering::Relaxed) {
                    debug!(
                        "anytls session {} received unexpected pre-auth cmd 0x{other:02x}",
                        self.seq
                    );
                    return false;
                }
            }
        }
        true
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(crate) fn peer_version(&self) -> u8 {
        self.peer_version.load(Ordering::Relaxed)
    }

    pub(super) fn auth_rejection(&self) -> Option<String> {
        self.auth_rejected
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(super) fn disconnect_reason(&self) -> Option<String> {
        self.disconnect_reason
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 把这个会话标成共享的多路复用会话：慢流会被踢掉
    /// （见 [`SLOW_STREAM_SEND_TIMEOUT`]），而不是施加队头反压。
    pub(super) fn set_evict_slow_streams(&self, on: bool) {
        self.evict_slow_streams.store(on, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(super) fn set_slow_stream_timeout(&self, timeout: Duration) {
        self.slow_stream_timeout_ms
            .store(timeout.as_millis() as u64, Ordering::Relaxed);
    }

    /// 从读任务把一个入站事件交给某一条流。
    /// 快路径是不阻塞的 `try_send`。这条流的队列满了时：
    /// - 专用（池化 TCP）会话保持原来的反压（等待消费者）；
    /// - 共享会话最多等 `slow_stream_timeout`，然后只踢掉这一条流
    ///   （注销并向服务端发 `cmdFIN`），其他流继续走。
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
            // 保留 TCP 背压，关闭会话时即使消费者仍持有满队列也要释放读端。
            let mut closed = self.closed_rx.clone();
            tokio::select! {
                _ = closed.wait_for(|v| *v) => {}
                _ = slot.tx.send(ev) => {}
            }
            return;
        }
        // 每次饱和的累计停顿预算：消费者若在每次等待到期前刚好腾出一个槽，
        // 也不能再无限期拖住其他流。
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

    /// 注销一条流，并告诉服务端关掉它。丢掉注册表里的 `Sender` 后，
    /// 本地接收方可以把已经排队的数据排空，然后看到 EOF。
    pub(super) fn evict_stream(&self, stream_id: u32) {
        if self.streams.remove(&stream_id).is_some() {
            self.send_fin_reliably(stream_id);
        }
    }

    /// 写队列暂时满时也不丢掉 `cmdFIN`：快路径用 `try_send`，否则起一个很小的任务等空位
    /// （会话写端消失后它自己会结束）。调用方必须刚刚把 `stream_id` 从 `streams` 里拿掉，
    /// 这样 `StreamGuard` 也不会再发一份重复的。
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

        // 唤醒所有还在活动的流和心跳等待者。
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

    /// 给已关闭的会话构造错误，覆盖每一种退出路径（`is_closed`、已关闭的
    /// `write_tx`，或被丢掉的心跳等待者），这样明确的 `AuthRejected` 证据（`CMD_ALERT`
    /// 或认证前回退）不会因为读端在 `ping_rtt` 开始前或入队心跳时关掉会话而丢掉。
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

    /// 控制连接正常时，共享 UDP 连接也可能单独失联。探测活跃和刚使用过的连接，
    /// 不依赖游戏服务器是否应答。连续失败仅关闭本次 UoT 会话。
    pub(super) fn watch_uot(self: &Arc<Self>, interval: Duration, timeout: Duration) {
        let weak = Arc::downgrade(self);
        let mut closed = self.closed_rx.clone();
        tokio::spawn(async move {
            let mut failures = 0;
            let mut last_stream = 0;
            loop {
                tokio::select! {
                    _ = closed.wait_for(|v| *v) => return,
                    _ = tokio::time::sleep(interval) => {}
                }
                let Some(session) = weak.upgrade() else {
                    return;
                };
                // DNS 等短流可能完全落在采样间隔内。探测失败后，即使最后一条流
                // 已退出，也要完成复查，否则下次开流可能一直复用失联的连接。
                let current = session.next_stream_id.load(Ordering::Relaxed);
                if failures == 0 && current == last_stream && session.streams.is_empty() {
                    continue;
                }
                last_stream = current;
                if session.ping_rtt(timeout).await.is_ok() {
                    failures = 0;
                    continue;
                }
                if session.is_closed() {
                    return;
                }
                failures += 1;
                if failures >= super::HEARTBEAT_MAX_CONSECUTIVE_TIMEOUTS {
                    warn!(failures, "AnyTLS UDP 会话心跳连续超时，下一包重新建连");
                    session.close();
                    return;
                }
            }
        });
    }

    /// 发送 AnyTLS v2 的 `cmdHeartRequest`，并测量往返时延。
    pub(crate) async fn ping_rtt(&self, timeout: Duration) -> Result<u64> {
        if self.is_closed() {
            return Err(self.closed_session_error("AnyTLS 会话已关闭"));
        }
        // 写队列拥塞和等待回包共用同一份预算，否则控制连接可能一直卡在入队。
        let started = Instant::now();
        let deadline = tokio::time::Instant::now() + timeout;
        let permit = tokio::time::timeout_at(deadline, self.write_tx.reserve())
            .await
            .context("AnyTLS 心跳超时")?
            .map_err(|_| self.closed_session_error("发送 AnyTLS 心跳失败"))?;
        if self.is_closed() {
            return Err(self.closed_session_error("AnyTLS 会话已关闭"));
        }

        let hid = self.next_heart_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.heart_waiters.insert(hid, tx);
        // 外层探测也可能被主动取消，此时不会走到 timeout 的错误分支。
        struct PendingHeartbeat<'a>(&'a AnyTlsSession, u32);
        impl Drop for PendingHeartbeat<'_> {
            fn drop(&mut self) {
                self.0.heart_waiters.remove(&self.1);
            }
        }
        let _pending = PendingHeartbeat(self, hid);
        if self.is_closed() {
            return Err(self.closed_session_error("AnyTLS 会话已关闭"));
        }
        permit.send(WriteCmd::Control {
            cmd: CMD_HEART_REQUEST,
            stream_id: hid,
            data: Vec::new(),
            set_buffering: Some(false),
        });
        let done_at = tokio::time::timeout_at(deadline, rx)
            .await
            .context("AnyTLS 心跳超时")?
            .map_err(|_| self.closed_session_error("AnyTLS 连接在心跳期间断开"))?;
        Ok(done_at.saturating_duration_since(started).as_millis() as u64)
    }

    /// 短暂等待最初的 `cmdServerSettings` 和 `cmdHeartResponse`，用来确认认证和 RTT。
    pub(super) async fn verify_v2_and_measure_rtt(&self, timeout: Duration) -> Result<u64> {
        let rtt = self.ping_rtt(timeout).await?;
        let mut rx = self.server_settings_rx.clone();
        if rx.borrow().is_none() {
            let _ = tokio::time::timeout(Duration::from_millis(200), rx.changed()).await;
        }
        Ok(rtt)
    }

    /// 在这个会话上开一条新的逻辑流，发送 `cmdSYN` 和 `cmdPSH(SocksAddr)`。
    /// 若这是一条刚缓冲起来的会话，把第 1 个包刷出去。
    pub(crate) async fn open_stream(
        self: &Arc<Self>,
        target: &TargetAddr,
        return_to_pool: bool,
    ) -> Result<(AnyTlsSendHalf, AnyTlsRecvHalf)> {
        if self.is_closed() {
            bail!("AnyTLS 会话已关闭");
        }
        // 先验证地址并一次预留 SYN、PSH 两个槽位。等待期间取消不会遗留流，
        // 也不会把本地排队时间算进服务端 SYNACK 超时。
        let mut addr_buf = BytesMut::with_capacity(64);
        target.encode_into(&mut addr_buf)?;
        let mut permits =
            tokio::time::timeout(super::HEARTBEAT_TIMEOUT, self.write_tx.reserve_many(2))
                .await
                .context("AnyTLS 开流写队列超时")?
                .map_err(|_| self.closed_session_error("AnyTLS 写队列已关闭"))?;
        if self.is_closed() {
            return Err(self.closed_session_error("AnyTLS 会话已关闭"));
        }
        let sid = self.next_stream_id.fetch_add(1, Ordering::Relaxed) + 1;
        let (ev_tx, ev_rx) = mpsc::channel(STREAM_RX_QUEUE);

        // 复用的 v2 会话（`sid >= 2`）上，3 秒内等 `cmdSYNACK`，这样半开、被黑洞的
        // TCP 会话能尽快清掉（与 `anytls-go` 一致）。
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
                    // 共享 UoT 由独立心跳判断整条连接是否可用。单流超时只发它的 FIN。
                    if sess.evict_slow_streams.load(Ordering::Relaxed) {
                        sess.evict_stream(sid);
                    } else {
                        sess.close();
                    }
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

        // close() 可能已在预留之后、注册之前清空过表。
        if self.is_closed() {
            self.streams.remove(&sid);
            return Err(self.closed_session_error("AnyTLS 会话已关闭"));
        }
        permits
            .next()
            .expect("reserved SYN slot")
            .send(WriteCmd::Control {
                cmd: CMD_SYN,
                stream_id: sid,
                data: Vec::new(),
                set_buffering: None,
            });
        permits
            .next()
            .expect("reserved PSH slot")
            .send(WriteCmd::Control {
                cmd: CMD_PSH,
                stream_id: sid,
                data: addr_buf.to_vec(),
                set_buffering: Some(false),
            });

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
    use protocol::anytls::encode_frame;

    #[tokio::test]
    async fn large_uot_packet_spans_multiple_psh_frames_without_truncation() {
        let data = Bytes::from(vec![0xab; 40_000]);
        let mut batch = Vec::with_capacity(65536);
        let mut shaper = PaddingShaper::new(false);
        assert!(!encode_write_cmd(
            &mut batch,
            &mut shaper,
            WriteCmd::Data {
                stream_id: 5,
                data: data.clone()
            }
        ));
        let mut input = batch.as_slice();
        let mut recovered = Vec::new();
        while !input.is_empty() {
            let (header, bytes) = read_frame(&mut input).await.unwrap();
            assert_eq!((header.cmd, header.stream_id), (CMD_PSH, 5));
            assert!(bytes.len() <= MAX_PSH_PAYLOAD);
            recovered.extend_from_slice(&bytes);
        }
        assert_eq!(recovered, data);
    }

    /// 会话写队列已满时踢掉慢流，仍然必须把 `cmdFIN` 送出去
    /// （否则服务端会永远留着这条流和它的 UDP 套接字）。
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

        // 预留全部槽位，确定性模拟写队列阻塞。心跳的超时也必须覆盖入队。
        let permits = sess.write_tx.reserve_many(SESSION_TX_QUEUE).await.unwrap();
        let err = tokio::time::timeout(
            Duration::from_secs(1),
            sess.ping_rtt(Duration::from_millis(30)),
        )
        .await
        .expect("heartbeat blocked on enqueue")
        .unwrap_err();
        assert!(err.to_string().contains("心跳超时"));
        assert!(sess.heart_waiters.is_empty());
        let target = TargetAddr::Domain("example.test".into(), 443);
        assert!(
            tokio::time::timeout(Duration::from_millis(30), sess.open_stream(&target, false))
                .await
                .is_err()
        );
        assert!(sess.streams.is_empty());
        assert_eq!(sess.next_stream_id.load(Ordering::Relaxed), 0);
        drop(permits);
        let invalid = TargetAddr::Domain("x".repeat(256), 443);
        assert!(sess.open_stream(&invalid, false).await.is_err());
        assert!(sess.streams.is_empty());

        // 服务端尚未读包，取消已入队的心跳也要释放等待者。
        assert!(
            tokio::time::timeout(
                Duration::from_millis(30),
                sess.ping_rtt(Duration::from_secs(5)),
            )
            .await
            .is_err()
        );
        assert!(sess.heart_waiters.is_empty());

        // 先把内核缓冲填到写端堵住，再把写队列完全填满。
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

        // 普通 TCP 保持背压，直到关闭会话。消费者可以一直持有已满的接收队列。
        let (tx, _consumer) = mpsc::channel(1);
        tx.try_send(StreamEvent::Data(Bytes::from_static(b"first")))
            .unwrap();
        let slot = StreamSlot {
            tx,
            synack_notify: Mutex::new(None),
            congested_since: Mutex::new(None),
        };
        let delivery = sess.deliver(100, &slot, StreamEvent::Data(Bytes::from_static(b"next")));
        tokio::pin!(delivery);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut delivery)
                .await
                .is_err()
        );

        let _ = resume_tx.send(());
        let got_fin = tokio::time::timeout(Duration::from_secs(20), srv)
            .await
            .expect("server never saw cmdFIN for the evicted stream")
            .unwrap();
        assert!(got_fin, "cmdFIN for the evicted stream was lost");
        sess.close();
        tokio::time::timeout(Duration::from_secs(1), delivery)
            .await
            .expect("reader stuck delivering to a closed session");
    }

    /// 认证前连接被丢或 TCP 重置（TLS 握手和心跳已发出，但还没有任何服务端帧）
    /// 必须保持可重试（`ConnectError::Other`），这样多 IP 节点会去试备用地址，
    /// 而不是误报密码错误。明确的 `CMD_ALERT` 和 HTTP 回退响应仍然返回 `ConnectError::AuthRejected`。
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

        // 1. 对端接受 TLS，读了认证和心跳，然后不发任何帧就断开。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let drop_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.clone().accept(tcp).await.unwrap();
            let mut sink = [0u8; 128];
            let _ = tls.read(&mut sink).await;
            // 还没发任何服务端帧就突然断开（模拟网络重置或挂掉的边缘节点）。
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

        // 2. 对端明确发送 CMD_ALERT，得到不可重试的 AuthRejected。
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

        // 3. 即使读端已经收到 CMD_ALERT 并在调用 `ping_rtt()` 之前关掉了会话，
        // 提前的 `is_closed()` 退出仍然必须返回 AuthRejected。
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
            // 不等 cmdHeartRequest，立刻发送 CMD_ALERT。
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

        // 接受 TCP，但把套接字开着、不说 TLS。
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
