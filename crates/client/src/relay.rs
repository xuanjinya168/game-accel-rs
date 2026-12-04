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

/// Transport-agnostic outbound proxy TCP send half (`QUIC` or `AnyTLS`).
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

/// Transport-agnostic outbound proxy TCP receive half (`QUIC` or `AnyTLS`).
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

/// Timeout for DIRECT (non-tunnelled) TCP dials from this machine.
pub(crate) const DIRECT_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// Idle timeout enforced on the remaining direction of a spliced TCP stream after
/// the opposite direction reaches EOF (prevents zombie local sockets / `active_tcp` leaks).
pub(crate) const HALF_CLOSE_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

#[derive(Debug, Default)]
pub struct ClientStats {
    pub connected: AtomicBool,
    pub active_tcp: AtomicU64,
    pub active_udp: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub rtt_ms: AtomicU64,
    /// Smoothed RFC 3550 jitter in tenths of a millisecond (`18` => `±1.8 ms`).
    pub jitter_tenths_ms: AtomicU32,
    /// Recent UDP lane packet loss ratio in basis points (`100` => `1.0%`).
    pub loss_bps: AtomicU32,
    /// Whether adaptive `< 200B` game packet dual-send is currently engaged.
    pub dup_active: AtomicBool,
    /// Unix timestamp (seconds) when the current tunnel session authenticated.
    pub connected_at_unix: AtomicU64,
    /// Live status of the optional domestic (secondary) tunnel in `Dual` mode.
    pub secondary_connected: AtomicBool,
    pub secondary_rtt_ms: AtomicU64,
}

impl ClientStats {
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

/// Atomically reserve an unused `flow_id` strictly within `[min_id, max_id]` and insert `tx`
/// into `dispatch`, skipping any currently occupied IDs even across wraparound.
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

/// Open a proxied TCP bidirectional QUIC stream and write the protocol-specific
/// open header (`GACL` or Hysteria2 `0x401`).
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

/// RAII guard ensuring `stats.active_tcp` is always decremented even if a relay task is cancelled.
struct ActiveTcpGuard(Arc<ClientStats>);

impl ActiveTcpGuard {
    fn new(stats: Arc<ClientStats>) -> Self {
        stats.active_tcp.fetch_add(1, Ordering::Relaxed);
        Self(stats)
    }
}

impl Drop for ActiveTcpGuard {
    fn drop(&mut self) {
        self.0
            .active_tcp
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(1))
            })
            .ok();
    }
}

/// Monotonic "last byte received on this stream" clock shared between the download task and
/// the AnyTLS drain logic (milliseconds since `base`, `0` = nothing received yet).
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
        // `+1` keeps a receive at the exact base instant distinguishable from "never".
        let ms = self.base.elapsed().as_millis() as u64 + 1;
        self.last_rx_ms.fetch_max(ms, Ordering::Relaxed);
    }

    /// Instant of the last received byte, if any.
    fn last_rx(&self) -> Option<tokio::time::Instant> {
        match self.last_rx_ms.load(Ordering::Relaxed) {
            0 => None,
            ms => Some(self.base + std::time::Duration::from_millis(ms - 1)),
        }
    }
}

/// Idle window after the local side finished uploading on an AnyTLS stream (which has no
/// half-close): the download keeps draining until this stream stays silent for this long.
pub(crate) const ANYTLS_DRAIN_IDLE: std::time::Duration = std::time::Duration::from_secs(5);

/// Wait for `d` (the download task) after the upload direction ended, aborting it once the
/// stream has been silent for `idle` measured from the LATER of upload-EOF and the last
/// received byte. Uses exact timestamps, so a reply arriving a few ms after upload-EOF can
/// no longer push the abort out to a second full window (the old 2x / 10s retention).
pub(crate) async fn drain_download_after_upload_eof(
    d: &mut tokio::task::JoinHandle<bool>,
    activity: &RxActivity,
    idle: std::time::Duration,
) -> bool {
    let upload_done_at = tokio::time::Instant::now();
    loop {
        let quiet_since = activity
            .last_rx()
            .map_or(upload_done_at, |t| t.max(upload_done_at));
        let deadline = quiet_since + idle;
        if tokio::time::Instant::now() >= deadline {
            d.abort();
            return true;
        }
        if let Ok(res) = tokio::time::timeout_at(deadline, &mut *d).await {
            return res.unwrap_or(false);
        }
    }
}

/// Copies `reader -> writer` while updating the global `ClientStats` counter and stamping
/// this stream's [`RxActivity`] clock, so idle-drain timeouts inspect *this* stream rather
/// than global traffic.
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
    let mut buf = vec![0u8; 32 * 1024];
    let mut total = 0u64;
    loop {
        let n = match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        activity.mark();
        if writer.write_all(&buf[..n]).await.is_err() {
            break;
        }
        let added = n as u64;
        total += added;
        global_counter.fetch_add(added, Ordering::Relaxed);
    }
    total
}

/// Fast-open TCP relay over an already-opened proxy stream whose open header has been
/// written (`GACL`, `Hysteria2`, or `AnyTLS`).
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
    let _active_guard = ActiveTcpGuard::new(stats.clone());
    let (mut s_read, mut s_write) = tokio::io::split(stream);
    let stream_rx = Arc::new(RxActivity::new());
    let (u_eof_tx, mut u_eof_rx) = tokio::sync::watch::channel(false);
    let (d_eof_tx, mut d_eof_rx) = tokio::sync::watch::channel(false);

    let stats_u = stats.clone();
    let u = tokio::spawn(async move {
        let _ = protocol::io::copy_with_counter_half_close(
            &mut s_read,
            &mut proxy_send,
            &stats_u.tx_bytes,
            &mut d_eof_rx,
            HALF_CLOSE_IDLE_TIMEOUT,
        )
        .await;
        proxy_send.finish();
        let _ = u_eof_tx.send(true);
    });

    let stats_d = stats.clone();
    let stream_rx_d = stream_rx.clone();
    let d = tokio::spawn(async move {
        let ok = match protocol {
            NodeProtocol::Gacl => {
                let ok = matches!(proxy_recv.read_u8().await, Ok(AUTH_OK));
                if ok {
                    let _ = protocol::io::copy_with_counter_half_close(
                        &mut proxy_recv,
                        &mut s_write,
                        &stats_d.rx_bytes,
                        &mut u_eof_rx,
                        HALF_CLOSE_IDLE_TIMEOUT,
                    )
                    .await;
                } else if let Some(reply) = fail_reply {
                    let _ = s_write.write_all(reply).await;
                }
                ok
            }
            NodeProtocol::Hysteria2 => {
                let ok = protocol::hy2::read_hy2_tcp_response(&mut proxy_recv)
                    .await
                    .is_ok();
                if ok {
                    let _ = protocol::io::copy_with_counter_half_close(
                        &mut proxy_recv,
                        &mut s_write,
                        &stats_d.rx_bytes,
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
                    &stats_d.rx_bytes,
                    &stream_rx_d,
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
        let _ = s_write.shutdown().await;
        let _ = d_eof_tx.send(true);
        ok
    });

    let ok = if protocol == NodeProtocol::AnyTls {
        // AnyTLS `cmdFIN` closes the full stream (no half-close):
        // - If server closes first (`d` finishes), abort `u` immediately so the pooled TLS session returns.
        // - If local app closes first (`u` finishes), keep draining `d` while *this* stream receives
        //   bytes and abort after `ANYTLS_DRAIN_IDLE` of exact silence on this stream (measured
        //   from the last received byte, preventing stuck half-closed streams without 2x lag).
        let mut u = u;
        let mut d = d;
        tokio::select! {
            d_res = &mut d => {
                u.abort();
                d_res.unwrap_or(false)
            }
            _ = &mut u => {
                drain_download_after_upload_eof(&mut d, &stream_rx, ANYTLS_DRAIN_IDLE).await
            }
        }
    } else {
        let ok = d.await.unwrap_or(false);
        if ok {
            let _ = u.await;
        } else {
            u.abort();
        }
        ok
    };
    if ok {
        Ok(())
    } else {
        bail!("remote failed to connect")
    }
}

/// DIRECT outbound: dial `target` from this machine (pinned to physical NIC when TUN is
/// active so it never loops back into TUN), then splice.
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

    /// Regression for the 2x drain retention: upload ends at t=0, one reply byte lands a few
    /// ms later, then the stream goes silent. The download must be aborted ~`idle` after that
    /// last byte, NOT after a second full idle window.
    #[tokio::test]
    async fn drain_aborts_one_idle_window_after_last_rx() {
        let idle = Duration::from_millis(300);
        let activity = Arc::new(RxActivity::new());
        let act_d = activity.clone();
        let mut d = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            act_d.mark();
            std::future::pending::<bool>().await
        });
        let started = tokio::time::Instant::now();
        let ok = drain_download_after_upload_eof(&mut d, &activity, idle).await;
        let elapsed = started.elapsed();
        assert!(ok);
        assert!(
            elapsed >= idle && elapsed < idle * 3 / 2,
            "drain took {elapsed:?}; expected ~{:?} (old logic: ~{:?})",
            idle + Duration::from_millis(20),
            idle * 2
        );
        assert!(d.await.unwrap_err().is_cancelled());
    }

    #[tokio::test]
    async fn drain_keeps_active_stream_until_it_goes_silent() {
        let idle = Duration::from_millis(200);
        let activity = Arc::new(RxActivity::new());
        let act_d = activity.clone();
        let mut d = tokio::spawn(async move {
            // Keep receiving every 100ms (< idle) for ~600ms, then go silent.
            for _ in 0..6 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                act_d.mark();
            }
            std::future::pending::<bool>().await
        });
        let started = tokio::time::Instant::now();
        assert!(drain_download_after_upload_eof(&mut d, &activity, idle).await);
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(780) && elapsed < Duration::from_millis(1100),
            "active stream aborted at {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn drain_returns_download_result_when_it_finishes() {
        let activity = RxActivity::new();
        let mut d = tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(30)).await;
            false
        });
        assert!(!drain_download_after_upload_eof(&mut d, &activity, Duration::from_secs(5)).await);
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
