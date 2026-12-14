use crate::AbortOnDrop;
use crate::error::ConnectError;
use crate::http_proxy::handle_http_proxy_client;
use crate::relay::{ActiveConnection, SOCKS_FLOW_MIN, relay_direct};
pub use crate::relay::{ClientStats, UdpDispatchMap};
use crate::rules::{Route, Router};
use crate::tunnel::{TunnelSession, Tunnels};
use anyhow::{Context, Result, bail};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures_util::stream::{FuturesUnordered, StreamExt};
use protocol::dedup::DedupWindow;
use protocol::frame::{ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, TargetAddr, UdpFrame};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tracing::{debug, info, warn};

/// 混合代理监听（HTTP、HTTPS CONNECT、SOCKS5 的 TCP 和 UDP），共用一个端口。
pub async fn run_mixed_proxy_server(
    listen_addr: SocketAddr,
    tunnels: Arc<Tunnels>,
    stats: Arc<ClientStats>,
    router: Arc<Router>,
    log_tx: Option<mpsc::UnboundedSender<String>>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let listener = bind_mixed_proxy(listen_addr).await?;
    serve_mixed_proxy(listener, tunnels, stats, router, log_tx, shutdown_rx).await
}

pub(crate) async fn bind_mixed_proxy(listen_addr: SocketAddr) -> Result<TcpListener> {
    Ok(TcpListener::bind(listen_addr)
        .await
        .map_err(|_| ConnectError::PortInUse {
            detail: format!("本地端口 {listen_addr} 被占用，无法监听聚合代理"),
        })?)
}

pub(crate) async fn serve_mixed_proxy(
    listener: TcpListener,
    tunnels: Arc<Tunnels>,
    stats: Arc<ClientStats>,
    router: Arc<Router>,
    log_tx: Option<mpsc::UnboundedSender<String>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let next_flow_id = Arc::new(AtomicU16::new(SOCKS_FLOW_MIN));
    let listen_addr = listener.local_addr()?;
    let msg = format!("本地聚合代理 (HTTP + SOCKS5) 已监听 {listen_addr}");
    info!("{}", msg);
    if let Some(tx) = &log_tx {
        let _ = tx.send(msg);
    }

    let mut clients = tokio::task::JoinSet::new();
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            result = clients.join_next(), if !clients.is_empty() => {
                if let Some(Err(error)) = result {
                    warn!("local proxy client task failed: {error}");
                }
            }
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(v) => v,
                    Err(e) => {
                        warn!("local proxy accept error: {e}");
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let tunnels = tunnels.clone();
                let next_flow_id = next_flow_id.clone();
                let stats = stats.clone();
                let router = router.clone();

                clients.spawn(async move {
                    let _ = stream.set_nodelay(true);
                    if let Err(e) = handle_mixed_client(stream, tunnels, next_flow_id, stats, router).await {
                        debug!("proxy client {} ended: {:#}", peer, e);
                    }
                });
            }
        }
    }
    clients.shutdown().await;
    Ok(())
}

async fn handle_mixed_client(
    stream: TcpStream,
    tunnels: Arc<Tunnels>,
    next_flow_id: Arc<AtomicU16>,
    stats: Arc<ClientStats>,
    router: Arc<Router>,
) -> Result<()> {
    let mut first = [0u8; 1];
    let n = stream.peek(&mut first).await?;
    if n == 0 {
        return Ok(());
    }
    if first[0] == 0x05 {
        handle_socks5_client(stream, tunnels, next_flow_id, stats, router).await
    } else {
        handle_http_proxy_client(stream, tunnels, stats, router).await
    }
}

async fn handle_socks5_client(
    mut client: TcpStream,
    tunnels: Arc<Tunnels>,
    next_flow_id: Arc<AtomicU16>,
    stats: Arc<ClientStats>,
    router: Arc<Router>,
) -> Result<()> {
    let mut head = [0u8; 2];
    client.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        bail!("unsupported socks version: {}", head[0]);
    }
    let mut methods = vec![0u8; head[1] as usize];
    client.read_exact(&mut methods).await?;
    client.write_all(&[0x05, 0x00]).await?;

    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 0x05 {
        bail!("invalid socks5 request version");
    }
    let cmd = req[1];
    let target = read_socks5_addr(&mut client, req[3]).await?;

    match cmd {
        0x01 => handle_tcp_connect(client, tunnels, target, stats, router).await,
        0x03 => handle_udp_associate(client, tunnels, next_flow_id, stats, router).await,
        other => {
            let _ = client
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            bail!("unsupported socks5 cmd: {other}");
        }
    }
}

async fn handle_tcp_connect(
    mut client: TcpStream,
    tunnels: Arc<Tunnels>,
    target: TargetAddr,
    stats: Arc<ClientStats>,
    router: Arc<Router>,
) -> Result<()> {
    const SOCKS_OK: &[u8] = &[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    const SOCKS_HOST_UNREACHABLE: &[u8] = &[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0];

    let route = router.decide(&target).await;
    let Some(tunnel) = tunnels.for_route(route) else {
        return relay_direct(
            &router,
            client,
            &target,
            Some(SOCKS_OK),
            &[],
            Some(SOCKS_HOST_UNREACHABLE),
        )
        .await;
    };

    let (quic_send, quic_recv) = tunnel.open_tcp(&target).await?;
    client.write_all(SOCKS_OK).await?;

    tunnel
        .relay_tcp(client, quic_send, quic_recv, stats, None)
        .await
        .with_context(|| format!("tcp to {}", target.to_host_port()))
}

struct SocksUdpLane {
    tunnel: Arc<TunnelSession>,
    id: u16,
    next_seq: u16,
    _pump: AbortOnDrop,
}

impl Drop for SocksUdpLane {
    fn drop(&mut self) {
        self.tunnel.release_flow(self.id);
    }
}

const MAX_DOMAIN_LOOKUPS: usize = 32;
const MAX_PENDING_PER_TARGET: usize = 8;

async fn route_domain(
    router: &Router,
    tunnels: &Tunnels,
    dst: TargetAddr,
) -> (TargetAddr, Route, Arc<[IpAddr]>) {
    let route = router.decide(&dst).await;
    let addresses = if let TargetAddr::Domain(host, _) = &dst
        && tunnels.for_route_live_udp(route).is_none()
    {
        router.resolve_udp_addresses(host).await
    } else {
        Arc::from([])
    };
    (dst, route, addresses)
}

async fn handle_udp_associate(
    mut tcp_ctrl: TcpStream,
    tunnels: Arc<Tunnels>,
    next_flow_id: Arc<AtomicU16>,
    stats: Arc<ClientStats>,
    router: Arc<Router>,
) -> Result<()> {
    let local_ip = tcp_ctrl.local_addr()?.ip();
    let std_udp = std::net::UdpSocket::bind(SocketAddr::new(local_ip, 0))?;
    protocol::udp::disable_udp_connreset(&std_udp)?;
    std_udp.set_nonblocking(true)?;
    let udp_sock = Arc::new(UdpSocket::from_std(std_udp)?);
    let bind_addr = udp_sock.local_addr()?;

    let mut reply = BytesMut::with_capacity(22);
    reply.put_slice(&[0x05, 0x00, 0x00]);
    TargetAddr::Ip(bind_addr).encode_into(&mut reply)?;
    tcp_ctrl.write_all(&reply).await?;

    let _active = ActiveConnection::new(&stats.active_udp);
    let (out_tx, mut out_rx) = mpsc::channel::<(TargetAddr, Bytes)>(512);
    let client_udp_addr = Arc::new(tokio::sync::RwLock::new(None));
    let tx = async {
        // UoT 与 Hysteria2 可转发大数据报。短缓冲会截断 Unix 数据报或让 Windows 报错退出。
        let mut buf = vec![0u8; 65_535];
        let mut primary_lane: Option<SocksUdpLane> = None;
        let mut secondary_lane: Option<SocksUdpLane> = None;
        let mut direct = [None, None];
        // 解析任务归属于本次 ASSOCIATE。同一目标合并查询，按到达顺序转发，IP 包不等待 DNS。
        let mut lookups = FuturesUnordered::new();
        let mut pending: HashMap<TargetAddr, VecDeque<Bytes>> = HashMap::new();
        let mut ready = VecDeque::new();
        let mut errors = protocol::udp::RecvErrorTracker::new();
        loop {
            let (dst, payload, route, addresses) = if let Some(packet) = ready.pop_front() {
                packet
            } else {
                let packet = tokio::select! {
                    Some((dst, route, ips)) = lookups.next(), if !lookups.is_empty() => {
                        if let Some(queue) = pending.remove(&dst) {
                            for payload in queue {
                                ready.push_back((dst.clone(), payload, route, Some(Arc::clone(&ips))));
                            }
                        }
                        continue;
                    }
                    result = udp_sock.recv_from(&mut buf) => result,
                };
                let (n, src) = match packet {
                    Ok(packet) => {
                        errors.on_ok();
                        packet
                    }
                    Err(e) => match errors.on_err(&e) {
                        protocol::udp::RecvErrorAction::Continue => continue,
                        protocol::udp::RecvErrorAction::AbortSession => {
                            debug!("SOCKS5 UDP receive failed: {e}");
                            break;
                        }
                    },
                };
                let Ok((dst, payload)) = parse_socks5_udp_packet(Bytes::copy_from_slice(&buf[..n]))
                else {
                    continue;
                };
                if *client_udp_addr.read().await != Some(src) {
                    *client_udp_addr.write().await = Some(src);
                }
                match dst {
                    TargetAddr::Ip(a) => (dst, payload, router.decide_ip_sync(a.ip()), None),
                    TargetAddr::Domain(..) => {
                        if let Some(queue) = pending.get_mut(&dst) {
                            if queue.len() < MAX_PENDING_PER_TARGET {
                                queue.push_back(payload);
                            } else {
                                stats.udp_queue_drops.fetch_add(1, Ordering::Relaxed);
                            }
                        } else if pending.len() < MAX_DOMAIN_LOOKUPS {
                            pending.insert(dst.clone(), VecDeque::from([payload]));
                            lookups.push(route_domain(&router, &tunnels, dst));
                        } else {
                            stats.udp_queue_drops.fetch_add(1, Ordering::Relaxed);
                        }
                        continue;
                    }
                }
            };
            let Some(tunnel) = tunnels.for_route_live_udp(route) else {
                let literal;
                let (ips, port) = match &dst {
                    TargetAddr::Ip(addr) => {
                        literal = [addr.ip()];
                        (literal.as_slice(), addr.port())
                    }
                    TargetAddr::Domain(_, port) => {
                        (addresses.as_deref().unwrap_or_default(), *port)
                    }
                };
                if ips.is_empty() {
                    stats.udp_resolve_drops.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let mut failed = true;
                for &ip in ips {
                    let a = SocketAddr::new(ip, port);
                    let lane: &mut Option<(Arc<UdpSocket>, AbortOnDrop)> =
                        &mut direct[usize::from(a.is_ipv6())];
                    if lane.as_ref().is_none_or(|(_, g)| g.0.is_finished()) {
                        let socket = match router.dialer.bind_udp_for(a) {
                            Ok(s) => Arc::new(s),
                            Err(e) => {
                                debug!("bind direct UDP for {a} failed: {e}");
                                continue;
                            }
                        };
                        let pump = spawn_direct_udp_reply_pump(
                            socket.clone(),
                            udp_sock.clone(),
                            client_udp_addr.clone(),
                        );
                        *lane = Some((socket, AbortOnDrop(pump)));
                    }
                    let Some((socket, _)) = lane else { continue };
                    match protocol::udp::try_send_to(socket, &payload, a) {
                        protocol::udp::TrySend::Sent(_) => {
                            failed = false;
                            break;
                        }
                        protocol::udp::TrySend::WouldBlock => {
                            stats.udp_queue_drops.fetch_add(1, Ordering::Relaxed);
                            failed = false;
                            break;
                        }
                        protocol::udp::TrySend::Failed(e) => {
                            debug!("direct udp send to {a} failed: {e}")
                        }
                    }
                }
                if failed {
                    stats.udp_send_drops.fetch_add(1, Ordering::Relaxed);
                }
                continue;
            };
            let is_primary = tunnels.is_primary(&tunnel);
            let lane = if is_primary {
                &mut primary_lane
            } else {
                &mut secondary_lane
            };
            if lane
                .as_ref()
                .is_some_and(|flow| !Arc::ptr_eq(&flow.tunnel, &tunnel))
            {
                *lane = None;
            }
            if lane.is_none() {
                let (f_tx, f_rx) = mpsc::channel::<UdpFrame>(256);
                let Some(id) = tunnel.reserve_socks_flow(&next_flow_id, f_tx) else {
                    warn!("SOCKS5 UDP flow_id space exhausted on {route:?} egress");
                    continue;
                };
                *lane = Some(SocksUdpLane {
                    id,
                    tunnel: tunnel.clone(),
                    next_seq: 0,
                    _pump: AbortOnDrop(tokio::spawn(pump_socks_udp_flow(
                        f_rx,
                        tunnel.should_dedup_rx(),
                        out_tx.clone(),
                    ))),
                });
            }
            let flow = lane.as_mut().expect("reserved UDP lane");
            let cur_seq = flow.next_seq;
            flow.next_seq = cur_seq.wrapping_add(1);
            if !tunnel.send_udp(flow.id, cur_seq, dst, payload, &stats) {
                if is_primary {
                    break;
                }
                *lane = None;
                continue;
            }
        }
    };
    let rx = async {
        while let Some((addr, payload)) = out_rx.recv().await {
            let Some(peer) = *client_udp_addr.read().await else {
                continue;
            };
            if let Ok(pkt) = build_socks5_udp_packet(&addr, &payload) {
                if let Err(e) = udp_sock.send_to(&pkt, peer).await {
                    warn!("local udp send error: {}", e);
                } else {
                    stats
                        .rx_bytes
                        .fetch_add(payload.len() as u64, Ordering::Relaxed);
                }
            }
        }
    };
    // 控制连接关闭或任一方向退出时同步释放 socket、流 ID 和转发任务。
    let control = async {
        let mut drain = [0u8; 16];
        while tcp_ctrl.read(&mut drain).await.unwrap_or(0) > 0 {}
    };
    tokio::select! {
        _ = control => {}
        _ = tx => {}
        _ = rx => {}
    }
    Ok(())
}

fn spawn_direct_udp_reply_pump(
    direct: Arc<UdpSocket>,
    local: Arc<UdpSocket>,
    peer: Arc<tokio::sync::RwLock<Option<SocketAddr>>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        let mut err_tracker = protocol::udp::RecvErrorTracker::new();
        loop {
            let (n, src) = match direct.recv_from(&mut buf).await {
                Ok(v) => {
                    err_tracker.on_ok();
                    v
                }
                Err(e) => match err_tracker.on_err(&e) {
                    protocol::udp::RecvErrorAction::Continue => continue,
                    protocol::udp::RecvErrorAction::AbortSession => break,
                },
            };
            let Some(client) = *peer.read().await else {
                continue;
            };
            let src = SocketAddr::new(src.ip().to_canonical(), src.port());
            if let Ok(pkt) = build_socks5_udp_packet(&TargetAddr::Ip(src), &buf[..n]) {
                let _ = local.send_to(&pkt, client).await;
            }
        }
    })
}

async fn pump_socks_udp_flow(
    mut rx: mpsc::Receiver<UdpFrame>,
    dedup_rx: bool,
    out: mpsc::Sender<(TargetAddr, Bytes)>,
) {
    let mut dedup = DedupWindow::new();
    while let Some(frame) = rx.recv().await {
        if dedup_rx && !dedup.check_and_insert(frame.seq) {
            continue;
        }
        if out.send((frame.addr, frame.payload)).await.is_err() {
            break;
        }
    }
}

async fn read_socks5_addr(stream: &mut TcpStream, atyp: u8) -> Result<TargetAddr> {
    match atyp {
        ATYP_IPV4 => {
            let mut raw = [0u8; 6];
            stream.read_exact(&mut raw).await?;
            let ip = Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]);
            let port = u16::from_be_bytes([raw[4], raw[5]]);
            Ok(TargetAddr::Ip(SocketAddr::from((ip, port))))
        }
        ATYP_IPV6 => {
            let mut raw = [0u8; 18];
            stream.read_exact(&mut raw).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&raw[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([raw[16], raw[17]]);
            Ok(TargetAddr::Ip(SocketAddr::from((ip, port))))
        }
        ATYP_DOMAIN => {
            let len = stream.read_u8().await? as usize;
            let mut raw = vec![0u8; len + 2];
            stream.read_exact(&mut raw).await?;
            let host = String::from_utf8(raw[..len].to_vec())?;
            let port = u16::from_be_bytes([raw[len], raw[len + 1]]);
            Ok(TargetAddr::Domain(host, port))
        }
        other => bail!("unsupported socks5 atyp: {other}"),
    }
}

fn parse_socks5_udp_packet(mut data: Bytes) -> Result<(TargetAddr, Bytes)> {
    if data.remaining() < 4 {
        bail!("socks5 udp packet too short");
    }
    let _rsv = data.get_u16();
    let frag = data.get_u8();
    if frag != 0 {
        bail!("fragmented socks5 udp not supported");
    }
    let addr = TargetAddr::decode_from(&mut data)?;
    Ok((addr, data))
}

fn build_socks5_udp_packet(addr: &TargetAddr, payload: &[u8]) -> Result<Bytes> {
    let mut buf = BytesMut::with_capacity(32 + payload.len());
    buf.put_slice(&[0x00, 0x00, 0x00]);
    addr.encode_into(&mut buf)?;
    buf.put_slice(payload);
    Ok(buf.freeze())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socks5_udp_packet_roundtrip() {
        let addr = TargetAddr::Domain("dns.google".to_string(), 53);
        let raw = build_socks5_udp_packet(&addr, b"query").unwrap();
        let (decoded_addr, payload) = parse_socks5_udp_packet(raw).unwrap();
        assert_eq!(decoded_addr, addr);
        assert_eq!(payload, Bytes::from_static(b"query"));
    }
}
