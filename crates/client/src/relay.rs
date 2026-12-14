use crate::anytls::{AnyTlsRecvHalf, AnyTlsSendHalf};
use crate::rules::Router;
use anyhow::{Context, Result, bail};
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use protocol::auth::AUTH_OK;
use protocol::domain::LinkQuality;
use protocol::frame::{TargetAddr, UdpFrame};
use protocol::share::NodeProtocol;
use quinn::Connection;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

/// 与传输无关的出站代理 TCP 发送半边（`QUIC` 或 `AnyTLS`）。
pub enum ProxySendStream {
    Quic(quinn::SendStream),
    AnyTls(AnyTlsSendHalf),
}

impl ProxySendStream {
    pub fn finish(&mut self) {
        match self {
            Self::Quic(s) => {
                let _ = s.finish();
            }
            Self::AnyTls(s) => s.finish(),
        }
    }
}

impl AsyncWrite for ProxySendStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Quic(s) => AsyncWrite::poll_write(Pin::new(s), cx, buf),
            Self::AnyTls(s) => AsyncWrite::poll_write(Pin::new(s), cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Quic(s) => AsyncWrite::poll_flush(Pin::new(s), cx),
            Self::AnyTls(s) => AsyncWrite::poll_flush(Pin::new(s), cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Quic(s) => AsyncWrite::poll_shutdown(Pin::new(s), cx),
            Self::AnyTls(s) => AsyncWrite::poll_shutdown(Pin::new(s), cx),
        }
    }
}

/// 与传输无关的出站代理 TCP 接收半边（`QUIC` 或 `AnyTLS`）。
pub enum ProxyRecvStream {
    Quic(quinn::RecvStream),
    AnyTls(AnyTlsRecvHalf),
}

impl ProxyRecvStream {
    pub(crate) fn anytls_dial_failed(&self) -> bool {
        match self {
            Self::Quic(_) => false,
            Self::AnyTls(r) => r.dial_failed(),
        }
    }
}

impl AsyncRead for ProxyRecvStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Quic(r) => Pin::new(r).poll_read(cx, buf),
            Self::AnyTls(r) => Pin::new(r).poll_read(cx, buf),
        }
    }
}

pub type UdpDispatchMap = Arc<DashMap<u16, mpsc::Sender<UdpFrame>>>;

pub(crate) const SOCKS_FLOW_MIN: u16 = 1;
pub(crate) const SOCKS_FLOW_MAX: u16 = 32767;
pub(crate) const TUN_FLOW_MIN: u16 = 32768;
pub(crate) const TUN_FLOW_MAX: u16 = 65534;

/// 从本机直连（不进隧道）的 TCP 拨号超时。
pub(crate) const DIRECT_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// 拼接的 TCP 流在另一方向到达 EOF 之后，剩下的方向强制执行的空闲超时
/// （避免僵尸本地套接字和 `active_tcp` 泄漏）。
pub(crate) const HALF_CLOSE_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

#[derive(Debug, Default)]
pub struct ClientStats {
    pub connected: AtomicBool,
    pub active_tcp: AtomicU64,
    pub active_udp: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub rtt_ms: AtomicU64,
    /// 平滑后的 RFC 3550 抖动，单位是十分之一毫秒（`18` 表示 `±1.8 ms`）。
    pub jitter_tenths_ms: AtomicU32,
    /// UDP 车道最近的丢包率，单位是基点（`100` 表示 `1.0%`）。
    pub loss_bps: AtomicU32,
    /// 小于 200 字节的 UDP 包，自适应双发当前是否开启。
    pub dup_active: AtomicBool,
    /// 当前隧道会话完成认证的 Unix 时间戳（秒）。
    pub connected_at_unix: AtomicU64,
    /// `Dual` 模式下可选国内（副）隧道的实时状态。
    pub secondary_connected: AtomicBool,
    pub secondary_retries: AtomicU64,
    pub udp_queue_drops: AtomicU64,
    pub udp_resolve_drops: AtomicU64,
    pub udp_send_drops: AtomicU64,
    pub udp_oversize_drops: AtomicU64,
    pub udp_accepted: AtomicU64,
    pub secondary_rtt_ms: AtomicU64,
}

impl ClientStats {
    pub(crate) fn dispatch_udp(&self, tx: &mpsc::Sender<UdpFrame>, frame: UdpFrame) -> bool {
        match tx.try_send(frame) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.udp_queue_drops.fetch_add(1, Ordering::Relaxed);
                true
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }

    pub fn transport_summary(&self) -> String {
        let load = |n: &AtomicU64| n.load(Ordering::Relaxed);
        format!(
            "TCP 活跃 {}，UDP 活跃 {}，隧道 UDP 上行入队 {}，队列丢弃 {}，超长 {}，解析丢弃 {}，其他发送丢弃 {}，副节点重试 {}",
            load(&self.active_tcp),
            load(&self.active_udp),
            load(&self.udp_accepted),
            load(&self.udp_queue_drops),
            load(&self.udp_oversize_drops),
            load(&self.udp_resolve_drops),
            load(&self.udp_send_drops),
            load(&self.secondary_retries)
        )
    }

    pub(crate) fn record_udp_send(
        &self,
        result: protocol::pacer::DatagramSendOutcome,
        len: usize,
    ) -> bool {
        use protocol::pacer::DatagramSendOutcome::*;
        let counter = match result {
            Accepted => {
                self.tx_bytes.fetch_add(len as u64, Ordering::Relaxed);
                &self.udp_accepted
            }
            QueueFull => &self.udp_queue_drops,
            Oversized => &self.udp_oversize_drops,
            Dropped => &self.udp_send_drops,
            Closed => return false,
        };
        counter.fetch_add(1, Ordering::Relaxed);
        true
    }

    pub fn reset(&self) {
        self.connected.store(false, Ordering::Relaxed);
        self.active_tcp.store(0, Ordering::Relaxed);
        self.active_udp.store(0, Ordering::Relaxed);
        self.tx_bytes.store(0, Ordering::Relaxed);
        self.rx_bytes.store(0, Ordering::Relaxed);
        self.rtt_ms.store(0, Ordering::Relaxed);
        self.jitter_tenths_ms.store(0, Ordering::Relaxed);
        self.loss_bps.store(0, Ordering::Relaxed);
        self.dup_active.store(false, Ordering::Relaxed);
        self.connected_at_unix.store(0, Ordering::Relaxed);
        self.secondary_retries.store(0, Ordering::Relaxed);
        self.udp_queue_drops.store(0, Ordering::Relaxed);
        self.udp_send_drops.store(0, Ordering::Relaxed);
        self.udp_resolve_drops.store(0, Ordering::Relaxed);
        self.udp_oversize_drops.store(0, Ordering::Relaxed);
        self.udp_accepted.store(0, Ordering::Relaxed);
        self.secondary_connected.store(false, Ordering::Relaxed);
        self.secondary_rtt_ms.store(0, Ordering::Relaxed);
    }

    pub fn link_quality(&self) -> LinkQuality {
        LinkQuality {
            rtt_ms: self.rtt_ms.load(Ordering::Relaxed),
            jitter_tenths_ms: self.jitter_tenths_ms.load(Ordering::Relaxed),
            loss_bps: self.loss_bps.load(Ordering::Relaxed),
            dup_active: self.dup_active.load(Ordering::Relaxed),
        }
    }

    pub fn uptime_secs(&self) -> u64 {
        if !self.connected.load(Ordering::Relaxed) {
            return 0;
        }
        let started = self.connected_at_unix.load(Ordering::Relaxed);
        if started == 0 {
            0
        } else {
            protocol::unix_now_secs().saturating_sub(started)
        }
    }
}

/// 在 `[min_id, max_id]` 内原子地预留一个未使用的 `flow_id`，并把 `tx` 插进 `dispatch`。
/// 即使绕回，也跳过当前已被占用的 ID。
pub(crate) fn reserve_flow_id(
    cursor: &AtomicU16,
    dispatch: &UdpDispatchMap,
    tx: mpsc::Sender<UdpFrame>,
    min_id: u16,
    max_id: u16,
) -> Option<u16> {
    let span = (max_id - min_id) as usize + 1;
    let mut slot = Some(tx);
    for _ in 0..span {
        let prev = cursor
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                let clamped = if cur < min_id || cur > max_id {
                    min_id
                } else {
                    cur
                };
                let next = if clamped >= max_id {
                    min_id
                } else {
                    clamped + 1
                };
                Some(next)
            })
            .unwrap_or(min_id);
        let id = if prev < min_id || prev > max_id {
            min_id
        } else {
            prev
        };
        if let Entry::Vacant(v) = dispatch.entry(id) {
            v.insert(slot.take().expect("sender present"));
            return Some(id);
        }
    }
    None
}

/// 打开一条被代理的双向 QUIC TCP 流，并写入协议相关的打开头（`GACL` 或 Hysteria2 的 `0x401`）。
pub(crate) async fn open_proxy_tcp_stream(
    conn: &Connection,
    protocol: NodeProtocol,
    target: &TargetAddr,
) -> Result<(ProxySendStream, ProxyRecvStream)> {
    let (mut quic_send, quic_recv) = conn.open_bi().await.context("open quic bi stream")?;
    match protocol {
        NodeProtocol::Gacl => target.write_tcp_open(&mut quic_send).await?,
        NodeProtocol::Hysteria2 => {
            protocol::hy2::write_hy2_tcp_request(&mut quic_send, target, 0).await?;
        }
        NodeProtocol::AnyTls => bail!("AnyTLS does not use QUIC streams"),
    }
    Ok((
        ProxySendStream::Quic(quic_send),
        ProxyRecvStream::Quic(quic_recv),
    ))
}

/// 连接正常结束或任务被取消时都要归还计数。
pub(crate) struct ActiveConnection<'a>(&'a AtomicU64);

impl<'a> ActiveConnection<'a> {
    pub(crate) fn new(counter: &'a AtomicU64) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}

impl Drop for ActiveConnection<'_> {
    fn drop(&mut self) {
        let _ = self
            .0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_sub(1));
    }
}

/// 单调的「这条流上最后一次收到字节」时钟，下载任务和 AnyTLS 排空逻辑共用
/// （相对 `base` 的毫秒数，`0` 表示还没收到过）。
pub(crate) struct RxActivity {
    base: tokio::time::Instant,
    last_rx_ms: AtomicU64,
}

impl RxActivity {
    pub(crate) fn new() -> Self {
        Self {
            base: tokio::time::Instant::now(),
            last_rx_ms: AtomicU64::new(0),
        }
    }

    fn mark(&self) {
        // `+1` 让恰好在基准时刻收到的数据，和「从没收到过」区分开。
        let ms = self.base.elapsed().as_millis() as u64 + 1;
        self.last_rx_ms.fetch_max(ms, Ordering::Relaxed);
    }

    /// 最后一次收到字节的时刻；还没收到过则为空。
    fn last_rx(&self) -> Option<tokio::time::Instant> {
        match self.last_rx_ms.load(Ordering::Relaxed) {
            0 => None,
            ms => Some(self.base + std::time::Duration::from_millis(ms - 1)),
        }
    }
}

/// AnyTLS 流（没有半关闭）上，本地侧上传结束后的空闲窗口：
/// 这条流沉默这么久之后，下载才停止排空。
pub(crate) const ANYTLS_DRAIN_IDLE: std::time::Duration = std::time::Duration::from_secs(5);

/// 上传方向结束后等待 `d`（下载任务）。从上传 EOF 和最后收到的字节这两者里较晚的那个算起，
/// 这条流沉默达到 `idle` 就中止它。用精确时间戳，所以上传 EOF 之后几毫秒才到的应答
/// 不会再把中止推到整整第二个窗口（旧的 2 倍、10 秒保留）。
pub(crate) async fn drain_download_after_upload_eof(
    d: impl Future<Output = bool>,
    activity: &RxActivity,
    idle: std::time::Duration,
) -> bool {
    tokio::pin!(d);
    let upload_done_at = tokio::time::Instant::now();
    loop {
        let quiet_since = activity
            .last_rx()
            .map_or(upload_done_at, |t| t.max(upload_done_at));
        let deadline = quiet_since + idle;
        if tokio::time::Instant::now() >= deadline {
            return true;
        }
        if let Ok(res) = tokio::time::timeout_at(deadline, &mut d).await {
            return res;
        }
    }
}

/// 把 `reader` 拷到 `writer`，同时更新全局 `ClientStats` 计数，并给这条流的 [`RxActivity`] 时钟打点，
/// 这样空闲排空超时看的是这条流，而不是全局流量。
async fn copy_with_stream_counter<R, W>(
    reader: &mut R,
    writer: &mut W,
    global_counter: &AtomicU64,
    activity: &RxActivity,
) -> u64
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = protocol::io::RelayBuffer::default();
    let mut total = 0u64;
    loop {
        let n = match reader.read(buf.bytes()).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        activity.mark();
        if writer.write_all(&buf.bytes()[..n]).await.is_err() {
            break;
        }
        buf.consumed(n);
        let added = n as u64;
        total += added;
        global_counter.fetch_add(added, Ordering::Relaxed);
    }
    total
}

/// 在已经打开、打开头已经写好的代理流上做快开 TCP 中继（`GACL`、`Hysteria2` 或 `AnyTLS`）。
pub(crate) async fn relay_fast_open<S>(
    stream: S,
    mut proxy_send: ProxySendStream,
    mut proxy_recv: ProxyRecvStream,
    protocol: NodeProtocol,
    stats: Arc<ClientStats>,
    fail_reply: Option<&'static [u8]>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let _active_guard = ActiveConnection::new(&stats.active_tcp);
    let (mut s_read, mut s_write) = tokio::io::split(stream);
    let stream_rx = RxActivity::new();
    let (u_eof_tx, mut u_eof_rx) = tokio::sync::watch::channel(false);
    let (d_eof_tx, mut d_eof_rx) = tokio::sync::watch::channel(false);

    let u = async {
        let _ = protocol::io::copy_with_counter_half_close(
            &mut s_read,
            &mut proxy_send,
            &stats.tx_bytes,
            &mut d_eof_rx,
            HALF_CLOSE_IDLE_TIMEOUT,
        )
        .await;
        proxy_send.finish();
        let _ = u_eof_tx.send(true);
    };

    let d = async {
        let ok = match protocol {
            NodeProtocol::Gacl | NodeProtocol::Hysteria2 => {
                // 只限制开流响应，不能给已建立的全双工长连接施加空闲超时。
                let response = async {
                    if protocol == NodeProtocol::Gacl {
                        matches!(proxy_recv.read_u8().await, Ok(AUTH_OK))
                    } else {
                        protocol::hy2::read_hy2_tcp_response(&mut proxy_recv)
                            .await
                            .is_ok()
                    }
                };
                let ok = tokio::time::timeout(HALF_CLOSE_IDLE_TIMEOUT, response)
                    .await
                    .unwrap_or(false);
                if ok {
                    let _ = protocol::io::copy_with_counter_half_close(
                        &mut proxy_recv,
                        &mut s_write,
                        &stats.rx_bytes,
                        &mut u_eof_rx,
                        HALF_CLOSE_IDLE_TIMEOUT,
                    )
                    .await;
                } else if let Some(reply) = fail_reply {
                    let _ = s_write.write_all(reply).await;
                }
                ok
            }
            NodeProtocol::AnyTls => {
                let n = copy_with_stream_counter(
                    &mut proxy_recv,
                    &mut s_write,
                    &stats.rx_bytes,
                    &stream_rx,
                )
                .await;
                let ok = !proxy_recv.anytls_dial_failed();
                if !ok
                    && n == 0
                    && let Some(reply) = fail_reply
                {
                    let _ = s_write.write_all(reply).await;
                }
                ok
            }
        };
        let _ = d_eof_tx.send(true);
        let _ = tokio::time::timeout(HALF_CLOSE_IDLE_TIMEOUT, s_write.shutdown()).await;
        ok
    };

    // 双向转发共用父任务。父任务被取消时不会留下独立的上传或下载任务。
    tokio::pin!(u, d);
    let ok = tokio::select! {
        result = &mut d => {
            if result && protocol != NodeProtocol::AnyTls {
                u.await;
            }
            result
        }
        _ = &mut u => {
            if protocol == NodeProtocol::AnyTls {
                // AnyTLS 的 FIN 关闭整条流。本地上传结束后，允许对端继续发送响应。
                drain_download_after_upload_eof(d, &stream_rx, ANYTLS_DRAIN_IDLE).await
            } else {
                d.await
            }
        }
    };
    if ok {
        Ok(())
    } else {
        bail!("remote failed to connect")
    }
}

/// 直连出站：从本机拨 `target`（TUN 开着时绑到物理网卡，避免绕回 TUN），然后拼接。
pub(crate) async fn relay_direct(
    router: &Router,
    mut client: TcpStream,
    target: &TargetAddr,
    ok_reply: Option<&[u8]>,
    upstream_preamble: &[u8],
    fail_reply: Option<&[u8]>,
) -> Result<()> {
    let mut upstream = match router
        .dialer
        .connect_target(target, DIRECT_CONNECT_TIMEOUT)
        .await
    {
        Ok(s) => s,
        Err(e) => {
            if let Some(reply) = fail_reply {
                let _ = client.write_all(reply).await;
            }
            bail!("direct connect {} failed: {e}", target.to_host_port());
        }
    };
    if let Some(reply) = ok_reply {
        client.write_all(reply).await?;
    }
    if !upstream_preamble.is_empty() {
        upstream.write_all(upstream_preamble).await?;
    }
    protocol::io::splice_half_close(client, upstream, HALF_CLOSE_IDLE_TIMEOUT).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// 2 倍排空保留的回归：上传在 t=0 结束，几毫秒后到达一个应答字节，然后流沉默。
    /// 下载必须在那个最后字节之后大约 `idle` 被中止，而不是再等整整一个空闲窗口。
    #[tokio::test]
    async fn drain_aborts_one_idle_window_after_last_rx() {
        let idle = Duration::from_millis(300);
        let activity = Arc::new(RxActivity::new());
        let act_d = activity.clone();
        let (held, released) = tokio::sync::oneshot::channel::<()>();
        let d = async move {
            let _held = held;
            tokio::time::sleep(Duration::from_millis(20)).await;
            act_d.mark();
            std::future::pending::<bool>().await
        };
        let started = tokio::time::Instant::now();
        let ok = drain_download_after_upload_eof(d, &activity, idle).await;
        let elapsed = started.elapsed();
        assert!(ok);
        assert!(
            elapsed >= idle && elapsed < idle * 3 / 2,
            "drain took {elapsed:?}; expected ~{:?} (old logic: ~{:?})",
            idle + Duration::from_millis(20),
            idle * 2
        );
        assert!(released.await.is_err(), "idle download must be cancelled");
    }

    #[tokio::test]
    async fn drain_keeps_active_stream_until_it_goes_silent() {
        let idle = Duration::from_millis(200);
        let activity = Arc::new(RxActivity::new());
        let act_d = activity.clone();
        let d = async move {
            // 大约 600 毫秒内每 100 毫秒收一次（短于 idle），然后沉默。
            for _ in 0..6 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                act_d.mark();
            }
            std::future::pending::<bool>().await
        };
        let started = tokio::time::Instant::now();
        assert!(drain_download_after_upload_eof(d, &activity, idle).await);
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(780) && elapsed < Duration::from_millis(1100),
            "active stream aborted at {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn drain_returns_download_result_when_it_finishes() {
        let activity = RxActivity::new();
        let d = async {
            tokio::time::sleep(Duration::from_millis(30)).await;
            false
        };
        assert!(!drain_download_after_upload_eof(d, &activity, Duration::from_secs(5)).await);
    }

    #[test]
    fn flow_id_partition_wraps_and_skips_occupied() {
        let dispatch: UdpDispatchMap = Arc::new(DashMap::new());
        let socks_cur = AtomicU16::new(SOCKS_FLOW_MAX - 1);
        let tun_cur = AtomicU16::new(TUN_FLOW_MAX - 1);

        let (tx0, _rx0) = mpsc::channel(1);
        dispatch.insert(SOCKS_FLOW_MIN, tx0);

        let id1 = reserve_flow_id(
            &socks_cur,
            &dispatch,
            mpsc::channel(1).0,
            SOCKS_FLOW_MIN,
            SOCKS_FLOW_MAX,
        )
        .unwrap();
        let id2 = reserve_flow_id(
            &socks_cur,
            &dispatch,
            mpsc::channel(1).0,
            SOCKS_FLOW_MIN,
            SOCKS_FLOW_MAX,
        )
        .unwrap();
        let id3 = reserve_flow_id(
            &socks_cur,
            &dispatch,
            mpsc::channel(1).0,
            SOCKS_FLOW_MIN,
            SOCKS_FLOW_MAX,
        )
        .unwrap();
        assert_eq!(id1, SOCKS_FLOW_MAX - 1);
        assert_eq!(id2, SOCKS_FLOW_MAX);
        assert_eq!(id3, SOCKS_FLOW_MIN + 1);
        assert!(id3 <= SOCKS_FLOW_MAX);

        let t1 = reserve_flow_id(
            &tun_cur,
            &dispatch,
            mpsc::channel(1).0,
            TUN_FLOW_MIN,
            TUN_FLOW_MAX,
        )
        .unwrap();
        let t2 = reserve_flow_id(
            &tun_cur,
            &dispatch,
            mpsc::channel(1).0,
            TUN_FLOW_MIN,
            TUN_FLOW_MAX,
        )
        .unwrap();
        let t3 = reserve_flow_id(
            &tun_cur,
            &dispatch,
            mpsc::channel(1).0,
            TUN_FLOW_MIN,
            TUN_FLOW_MAX,
        )
        .unwrap();
        assert_eq!(t1, TUN_FLOW_MAX - 1);
        assert_eq!(t2, TUN_FLOW_MAX);
        assert_eq!(t3, TUN_FLOW_MIN);

        let tiny_cur = AtomicU16::new(10);
        let tiny_map: UdpDispatchMap = Arc::new(DashMap::new());
        assert_eq!(
            reserve_flow_id(&tiny_cur, &tiny_map, mpsc::channel(1).0, 10, 11),
            Some(10)
        );
        assert_eq!(
            reserve_flow_id(&tiny_cur, &tiny_map, mpsc::channel(1).0, 10, 11),
            Some(11)
        );
        assert_eq!(
            reserve_flow_id(&tiny_cur, &tiny_map, mpsc::channel(1).0, 10, 11),
            None
        );
    }
}
