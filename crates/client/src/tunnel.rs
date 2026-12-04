//! `TunnelSession` deep module (*A Philosophy of Software Design*, Ousterhout).
//!
//! Hides dual-lane QUIC connection separation (`tcp_conn` vs `udp_conn`), adaptive `< 200B`
//! packet duplication pacing, AnyTLS TCP session pooling + UoT v2 UDP framing, UDP flow-ID
//! partitioning, and `GACL` / `Hysteria2` / `AnyTLS` wire encoding behind a narrow,
//! protocol-agnostic interface consumed by SOCKS5, HTTP proxy, and Wintun TUN.

use crate::anytls::AnyTlsClient;
use crate::relay::{
    ClientStats, ProxyRecvStream, ProxySendStream, SOCKS_FLOW_MAX, SOCKS_FLOW_MIN, TUN_FLOW_MAX,
    TUN_FLOW_MIN, UdpDispatchMap, open_proxy_tcp_stream, relay_fast_open, reserve_flow_id,
};
use crate::rules::Route;
use anyhow::Result;
use bytes::Bytes;
use protocol::frame::{FLAG_GAME_MODE, TargetAddr, UdpFrame};
use protocol::pacer::{UdpDupPacer, send_datagram_checked};
use protocol::share::NodeProtocol;
use quinn::Connection;
use std::sync::Arc;
use std::sync::atomic::AtomicU16;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

enum TunnelTransport {
    Quic {
        tcp_conn: Connection,
        udp_conn: Connection,
        pacer: UdpDupPacer,
    },
    AnyTls {
        client: Arc<AnyTlsClient>,
    },
}

pub struct TunnelSession {
    transport: TunnelTransport,
    udp_dispatch: UdpDispatchMap,
    protocol: NodeProtocol,
    game_dup: bool,
}

/// Both upstream tunnels of the session, keyed by the router's verdict.
pub struct Tunnels {
    primary: Arc<TunnelSession>,
    secondary: Option<Arc<TunnelSession>>,
}

impl Tunnels {
    pub fn new(primary: Arc<TunnelSession>, secondary: Option<Arc<TunnelSession>>) -> Arc<Self> {
        Arc::new(Self { primary, secondary })
    }

    pub fn primary(&self) -> &Arc<TunnelSession> {
        &self.primary
    }

    pub fn secondary(&self) -> Option<&Arc<TunnelSession>> {
        self.secondary.as_ref()
    }

    pub fn is_primary(&self, tunnel: &Arc<TunnelSession>) -> bool {
        Arc::ptr_eq(&self.primary, tunnel)
    }

    /// Preferred TUN interface MTU for this session: `TUN_MTU_TCP` (1400) when every
    /// active tunnel uses TCP (`AnyTLS`), otherwise `TUN_MTU` (1120) so QUIC/Hysteria2
    /// UDP datagrams stay safely below `DEFAULT_INITIAL_MTU`.
    pub fn preferred_tun_mtu(&self) -> u16 {
        let primary_tcp = self.primary.is_tcp_transport();
        let secondary_tcp = self.secondary.as_ref().is_none_or(|s| s.is_tcp_transport());
        if primary_tcp && secondary_tcp {
            protocol::TUN_MTU_TCP
        } else {
            protocol::TUN_MTU
        }
    }

    /// Tunnel that should carry `route`. `Direct` yields `None`; a missing domestic lane also
    /// yields `None`, so callers never send domestic traffic through the foreign node.
    pub fn for_route(&self, route: Route) -> Option<&Arc<TunnelSession>> {
        match route {
            Route::Primary => Some(&self.primary),
            Route::Secondary => self.secondary.as_ref(),
            Route::Direct => None,
        }
    }

    /// Same as [`Self::for_route`], except a dead secondary (domestic) UDP lane immediately
    /// returns `None` so callers degrade domestic UDP to DIRECT without waiting for the async
    /// watchdog to flip `DomesticEgressCell`.
    pub fn for_route_live_udp(&self, route: Route) -> Option<&Arc<TunnelSession>> {
        match route {
            Route::Primary => Some(&self.primary),
            Route::Secondary => self.secondary.as_ref().filter(|s| !s.is_udp_closed()),
            Route::Direct => None,
        }
    }
}

impl TunnelSession {
    pub(crate) fn new_quic(
        tcp_conn: Connection,
        udp_conn: Connection,
        pacer: UdpDupPacer,
        udp_dispatch: UdpDispatchMap,
        protocol: NodeProtocol,
        game_dup: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            transport: TunnelTransport::Quic {
                tcp_conn,
                udp_conn,
                pacer,
            },
            udp_dispatch,
            protocol,
            game_dup: game_dup && protocol == NodeProtocol::Gacl,
        })
    }

    pub(crate) fn new_anytls(client: Arc<AnyTlsClient>, udp_dispatch: UdpDispatchMap) -> Arc<Self> {
        Arc::new(Self {
            transport: TunnelTransport::AnyTls { client },
            udp_dispatch,
            protocol: NodeProtocol::AnyTls,
            game_dup: false,
        })
    }

    pub fn game_dup_enabled(&self) -> bool {
        self.game_dup
    }

    pub fn is_tcp_transport(&self) -> bool {
        matches!(self.transport, TunnelTransport::AnyTls { .. })
    }

    pub fn is_udp_closed(&self) -> bool {
        match &self.transport {
            TunnelTransport::Quic { udp_conn, .. } => udp_conn.close_reason().is_some(),
            TunnelTransport::AnyTls { client } => client.is_closed(),
        }
    }

    /// Shared duplicate-send pacer of this tunnel's UDP lane (`Some` for QUIC, `None` for AnyTLS).
    pub fn pacer(&self) -> Option<&UdpDupPacer> {
        match &self.transport {
            TunnelTransport::Quic { pacer, .. } => Some(pacer),
            TunnelTransport::AnyTls { .. } => None,
        }
    }

    /// Whether inbound UDP frames carry monotonic dedup sequence numbers (`GACL` only).
    pub fn should_dedup_rx(&self) -> bool {
        self.protocol == NodeProtocol::Gacl
    }

    pub fn dispatch_map(&self) -> &UdpDispatchMap {
        &self.udp_dispatch
    }

    pub fn reserve_socks_flow(
        &self,
        cursor: &AtomicU16,
        tx: mpsc::Sender<UdpFrame>,
    ) -> Option<u16> {
        reserve_flow_id(
            cursor,
            &self.udp_dispatch,
            tx,
            SOCKS_FLOW_MIN,
            SOCKS_FLOW_MAX,
        )
    }

    pub fn reserve_tun_flow(&self, cursor: &AtomicU16, tx: mpsc::Sender<UdpFrame>) -> Option<u16> {
        reserve_flow_id(cursor, &self.udp_dispatch, tx, TUN_FLOW_MIN, TUN_FLOW_MAX)
    }

    pub fn release_flow(&self, flow_id: u16) {
        self.udp_dispatch.remove(&flow_id);
        if let TunnelTransport::AnyTls { client } = &self.transport {
            client.release_udp_flow(flow_id);
        }
    }

    /// Opens a proxied TCP bidirectional stream and writes the protocol-appropriate open
    /// header (`GACL`, `Hysteria2 0x401`, or `AnyTLS cmdSYN + SocksAddr`).
    pub async fn open_tcp(
        &self,
        target: &TargetAddr,
    ) -> Result<(ProxySendStream, ProxyRecvStream)> {
        match &self.transport {
            TunnelTransport::Quic { tcp_conn, .. } => {
                open_proxy_tcp_stream(tcp_conn, self.protocol, target).await
            }
            TunnelTransport::AnyTls { client } => {
                let (send, recv) = client.open_stream(target).await?;
                Ok((ProxySendStream::AnyTls(send), ProxyRecvStream::AnyTls(recv)))
            }
        }
    }

    /// Splices `stream` with an already-opened fast-open proxy TCP stream, verifying dial status.
    pub async fn relay_tcp<S>(
        &self,
        stream: S,
        proxy_send: ProxySendStream,
        proxy_recv: ProxyRecvStream,
        stats: Arc<ClientStats>,
        fail_reply: Option<&'static [u8]>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        relay_fast_open(
            stream,
            proxy_send,
            proxy_recv,
            self.protocol,
            stats,
            fail_reply,
        )
        .await
    }

    /// Sends a proxied UDP datagram on the dedicated low-latency UDP QUIC lane (engaging adaptive
    /// `< 200B` dual-send on `GACL` or automatic datagram fragmentation on `Hysteria2`) or via
    /// sing-box UoT v2 over `AnyTLS`. Returns `false` if the underlying tunnel is closed.
    pub fn send_udp(
        &self,
        flow_id: u16,
        seq: u16,
        is_game_pkt: bool,
        dst: TargetAddr,
        payload: Bytes,
    ) -> bool {
        match &self.transport {
            TunnelTransport::Quic {
                udp_conn, pacer, ..
            } => {
                let use_game_dup = self.game_dup && is_game_pkt;
                match self.protocol {
                    NodeProtocol::Gacl => {
                        let flags = if use_game_dup { FLAG_GAME_MODE } else { 0 };
                        let frame = UdpFrame {
                            flow_id,
                            seq,
                            flags,
                            addr: dst,
                            payload,
                        };
                        if let Ok(encoded) = frame.encode() {
                            if !send_datagram_checked(udp_conn, encoded.clone()) {
                                return false;
                            }
                            if use_game_dup {
                                pacer.schedule_dup(encoded);
                            }
                        }
                        true
                    }
                    NodeProtocol::Hysteria2 => {
                        let max_dgram = udp_conn.max_datagram_size().unwrap_or(1150);
                        let addr_str = dst.to_host_port();
                        let pkts = protocol::hy2::encode_hy2_udp_datagrams(
                            flow_id as u32,
                            seq,
                            &addr_str,
                            &payload,
                            max_dgram,
                        );
                        for pkt in pkts {
                            if !send_datagram_checked(udp_conn, pkt) {
                                return false;
                            }
                        }
                        true
                    }
                    NodeProtocol::AnyTls => false,
                }
            }
            TunnelTransport::AnyTls { client } => {
                client.send_udp(flow_id, dst, payload, &self.udp_dispatch)
            }
        }
    }
}
