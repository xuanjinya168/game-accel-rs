//! Native AnyTLS v2 client transport: TLS session pool, dynamic padding shaper,
//! multiplexed logical streams (`cmdSYN`/`cmdSYNACK`/`cmdPSH`/`cmdFIN`), heartbeat RTT
//! monitoring, and sing-box UDP-over-TCP v2 (UoT v2) per-flow UDP tunneling.

mod session;
mod stream;

pub use stream::{AnyTlsRecvHalf, AnyTlsSendHalf};

use self::session::{AllSessions, AnyTlsSession, IdlePool, SessionCloseGuard};
use crate::AbortOnDrop;
use crate::quic::{
    PROBE_TOTAL_TIMEOUT, build_rustls_client_config, race_candidates_within, resolve_server_addrs,
};
use crate::relay::UdpDispatchMap;
use anyhow::{Context, Result, bail};
use bytes::Bytes;
use dashmap::DashMap;
use protocol::anytls::{
    PaddingFactory, UOT_V2_MAGIC_HOST, UotRequest, encode_uot_packet, read_uot_packet,
};
use protocol::frame::{TargetAddr, UdpFrame};
use rustls::pki_types::ServerName;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, watch};
use tracing::debug;

const IDLE_CHECK_INTERVAL: Duration = Duration::from_secs(30);
const IDLE_SESSION_TIMEOUT: Duration = Duration::from_secs(60);
const MIN_IDLE_SESSION: usize = 2;
const PREWARM_IDLE_SESSIONS: usize = 2;
const MAX_IDLE_SESSIONS: usize = 16;
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(5);
const UOT_FLOW_SAFETY_IDLE_TIMEOUT: Duration = Duration::from_secs(200);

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
        // `connect()` itself runs under the caller's handshake timeout: if it is cancelled while
        // verifying, the control session must not linger with its background tasks.
        let control_guard = SessionCloseGuard::new(control);
        all_sessions
            .lock()
            .unwrap()
            .insert(1, Arc::downgrade(control_guard.session()));

        let initial_rtt = control_guard
            .session()
            .verify_v2_and_measure_rtt(HEARTBEAT_TIMEOUT)
            .await?;
        let control = control_guard.disarm();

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

        // Prewarm idle pooled TLS sessions asynchronously so initial concurrent page loads
        // skip cold TCP + TLS 1.3 handshakes without delaying `connect()`.
        client.spawn_prewarm(PREWARM_IDLE_SESSIONS);

        Ok((client, initial_rtt))
    }

    fn spawn_prewarm(self: &Arc<Self>, count: usize) {
        for _ in 0..count {
            let weak = Arc::downgrade(self);
            tokio::spawn(async move {
                let Some(client) = weak.upgrade() else {
                    return;
                };
                if client.is_closed() {
                    return;
                }
                let already_warm = client
                    .idle_pool
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .len();
                if already_warm >= count {
                    return;
                }
                match client.dial_pooled_session().await {
                    Ok(sess) => client.push_idle_session(sess),
                    Err(e) => debug!("anytls pool prewarm dial skipped: {e:#}"),
                }
            });
        }
    }

    fn push_idle_session(&self, sess: Arc<AnyTlsSession>) {
        if self.is_closed() || sess.is_closed() {
            sess.close();
            return;
        }
        let evicted = {
            let mut pool = self.idle_pool.lock().unwrap_or_else(|e| e.into_inner());
            if self.is_closed() || sess.is_closed() {
                drop(pool);
                sess.close();
                return;
            }
            pool.insert(sess.seq, (Instant::now(), sess));
            let mut extra = Vec::new();
            while pool.len() > MAX_IDLE_SESSIONS {
                if let Some((_, (_, oldest))) = pool.pop_first() {
                    extra.push(oldest);
                }
            }
            extra
        };
        for old in evicted {
            old.close();
        }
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
        let fresh = SessionCloseGuard::new(self.dial_pooled_session().await?);
        let pair = fresh.session().open_stream(target, true).await?;
        // The stream halves now own the session (and return it to the pool when done).
        fresh.disarm();
        Ok(pair)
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
            // Shared by every UDP/DNS flow: a single slow flow must never freeze the others.
            fresh.set_evict_slow_streams(true);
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

pub(crate) fn parse_server_name(
    raw: &str,
    fallback_addr: SocketAddr,
) -> Result<ServerName<'static>> {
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
    let deadline = tokio::time::Instant::now() + PROBE_TOTAL_TIMEOUT;
    let candidates = tokio::time::timeout_at(deadline, resolve_server_addrs(server))
        .await
        .context("测速超时 (>4s)")??;
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());

    // Race the same candidate list the real connect uses, allocating staggers from the
    // post-DNS `remaining` budget so all 4 candidates get a chance even when earlier ones hang.
    race_candidates_within(&candidates, remaining, |server_addr| async move {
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
        // Close on cancellation too (losing race candidate / 4s probe timeout): the
        // background tasks hold their own `Arc`, so a skipped `close()` would leak the socket.
        let guard = SessionCloseGuard::new(sess);
        guard
            .session()
            .verify_v2_and_measure_rtt(Duration::from_secs(3))
            .await
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::session::WriteCmd;
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::AsyncReadExt;
    use tokio::sync::oneshot;
    use tokio_rustls::TlsAcceptor;

    /// `close()` must end the writer task and release the OS socket even when the write queue
    /// is full (so `WriteCmd::Close` cannot be enqueued) and the writer is blocked on a peer
    /// that stopped reading.
    #[tokio::test]
    async fn close_releases_socket_even_when_write_queue_is_full() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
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

    fn test_tls_acceptor() -> TlsAcceptor {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
        let srv_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        TlsAcceptor::from(Arc::new(srv_cfg))
    }

    /// A probe cancelled while waiting for the heartbeat (losing race candidate / overall probe
    /// timeout) must still close the TLS session instead of leaking the socket.
    #[tokio::test]
    async fn cancelled_probe_session_is_closed_by_guard() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let acceptor = test_tls_acceptor();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            // Never answer the heartbeat; just wait for the client to go away.
            let mut buf = vec![0u8; 4096];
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
        let probe = async move {
            let guard = SessionCloseGuard::new(sess);
            guard
                .session()
                .verify_v2_and_measure_rtt(Duration::from_secs(3))
                .await
        };
        // Cancel mid-heartbeat, exactly like a losing candidate in `race_candidates`.
        assert!(
            tokio::time::timeout(Duration::from_millis(200), probe)
                .await
                .is_err()
        );
        tokio::time::timeout(Duration::from_secs(2), srv)
            .await
            .expect("cancelled probe left the TLS session open")
            .unwrap();
    }

    /// On the shared (UoT) session, one stream whose consumer never reads must NOT block
    /// delivery to the other streams: it is evicted after the bounded wait, while the fast
    /// stream keeps receiving, and the server is told to close only the slow stream.
    #[tokio::test]
    async fn slow_stream_does_not_block_other_streams_on_shared_session() {
        use protocol::anytls::{CMD_FIN, CMD_PSH, CMD_SYN, encode_frame, read_frame};

        let _ = rustls::crypto::ring::default_provider().install_default();
        let acceptor = test_tls_acceptor();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (fin_tx, fin_rx) = oneshot::channel::<u32>();

        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            let (mut rd, mut wr) = tokio::io::split(tls);
            // Auth header: sha256(32) + u16 padding len + padding.
            let mut hdr = [0u8; 34];
            rd.read_exact(&mut hdr).await.unwrap();
            let pad = u16::from_be_bytes([hdr[32], hdr[33]]) as usize;
            let mut skip = vec![0u8; pad];
            rd.read_exact(&mut skip).await.unwrap();

            let mut synced = Vec::new();
            while synced.len() < 2 {
                let (h, _) = read_frame(&mut rd).await.unwrap();
                if h.cmd == CMD_SYN {
                    synced.push(h.stream_id);
                }
            }
            let (slow, fast) = (synced[0], synced[1]);
            // Flood the slow stream far beyond its 128-slot queue, then talk to the fast one.
            let chunk = vec![0xAAu8; 512];
            for _ in 0..400 {
                wr.write_all(&encode_frame(CMD_PSH, slow, &chunk).unwrap())
                    .await
                    .unwrap();
            }
            wr.write_all(&encode_frame(CMD_PSH, fast, b"fast-ok").unwrap())
                .await
                .unwrap();
            wr.flush().await.unwrap();

            let mut fin_tx = Some(fin_tx);
            while let Ok((h, _)) = read_frame(&mut rd).await {
                if h.cmd == CMD_FIN
                    && let Some(tx) = fin_tx.take()
                {
                    let _ = tx.send(h.stream_id);
                }
            }
            slow
        });

        let sess = AnyTlsSession::dial(
            7,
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
        sess.set_evict_slow_streams(true);
        sess.set_slow_stream_timeout(Duration::from_millis(200));

        let target = TargetAddr::Domain(UOT_V2_MAGIC_HOST.to_string(), 0);
        let (_slow_send, mut slow_recv) = sess.open_stream(&target, false).await.unwrap();
        let (_fast_send, mut fast_recv) = sess.open_stream(&target, false).await.unwrap();

        // The fast stream must get its data although the slow stream is never read.
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(3), fast_recv.read(&mut buf))
            .await
            .expect("fast stream was blocked by the slow stream")
            .unwrap();
        assert_eq!(&buf[..n], b"fast-ok");

        // Only the slow stream was evicted: server receives cmdFIN for it.
        let fin_sid = tokio::time::timeout(Duration::from_secs(3), fin_rx)
            .await
            .expect("no cmdFIN for the evicted slow stream")
            .unwrap();
        assert!(!sess.is_closed(), "session must survive a slow stream");

        // The slow stream drains what was already queued and then sees EOF.
        let mut total = 0usize;
        let mut big = vec![0u8; 64 * 1024];
        loop {
            let n = tokio::time::timeout(Duration::from_secs(3), slow_recv.read(&mut big))
                .await
                .expect("evicted slow stream never reached EOF")
                .unwrap();
            if n == 0 {
                break;
            }
            total += n;
        }
        assert!(
            total > 0 && total < 400 * 512,
            "slow stream drained {total} bytes"
        );

        sess.close();
        let slow_sid = tokio::time::timeout(Duration::from_secs(3), srv)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fin_sid, slow_sid);
    }
}
