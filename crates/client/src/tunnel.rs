//! `TunnelSession` 深模块（《软件设计哲学》，Ousterhout）。
//! 把双车道 QUIC 连接的分离（`tcp_conn` 对 `udp_conn`）、小于 200 字节的自适应
//! 包副本节拍、AnyTLS 的 TCP 会话池加 UoT v2 UDP 组帧、UDP 流 ID 分段，
//! 以及 `GACL` / `Hysteria2` / `AnyTLS` 的线上编码，藏在一个窄的、与协议无关的接口后面，
//! 给 SOCKS5、HTTP 代理和 Wintun TUN 用。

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

/// 会话的两条上游隧道，按路由器的判定来取。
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

    /// 这个会话偏好的 TUN 接口 MTU：每条活动隧道都是 TCP（`AnyTLS`）时用 `TUN_MTU_TCP`（1400），
    /// 否则用 `TUN_MTU`（1120），让 QUIC/Hysteria2 的 UDP 数据报安全地低于 `DEFAULT_INITIAL_MTU`。
    pub fn preferred_tun_mtu(&self) -> u16 {
        let primary_tcp = self.primary.is_tcp_transport();
        let secondary_tcp = self.secondary.as_ref().is_none_or(|s| s.is_tcp_transport());
        if primary_tcp && secondary_tcp {
            protocol::TUN_MTU_TCP
        } else {
            protocol::TUN_MTU
        }
    }

    /// 应该承载 `route` 的隧道。`Direct` 得到 `None`；国内车道不在也得到 `None`，
    /// 这样调用方绝不会把国内流量送进境外节点。
    pub fn for_route(&self, route: Route) -> Option<&Arc<TunnelSession>> {
        match route {
            Route::Primary => Some(&self.primary),
            Route::Secondary => self.secondary.as_ref(),
            Route::Direct => None,
        }
    }

    /// 和 [`Self::for_route`] 一样，但副（国内）UDP 车道已经死了就立刻返回 `None`，
    /// 这样调用方可以把国内 UDP 降级成直连，不必等异步看门狗去改 `DomesticEgressCell`。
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

    /// 这条隧道 UDP 车道共用的副本发送节拍器（QUIC 为 `Some`，AnyTLS 为 `None`）。
    pub fn pacer(&self) -> Option<&UdpDupPacer> {
        match &self.transport {
            TunnelTransport::Quic { pacer, .. } => Some(pacer),
            TunnelTransport::AnyTls { .. } => None,
        }
    }

    /// 入站 UDP 帧是否带单调的去重序号（只有 `GACL`）。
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

    /// 打开一条被代理的双向 TCP 流，并写入对应协议的打开头
    /// （`GACL`、`Hysteria2 0x401`，或 `AnyTLS cmdSYN + SocksAddr`）。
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

    /// 把 `stream` 和一条已经打开的快开代理 TCP 流拼接起来，并核对拨号状态。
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

    /// 在专用的低延迟 UDP QUIC 车道上发送一个被代理的 UDP 数据报（`GACL` 上对小于 200 字节开启自适应双发，
    /// `Hysteria2` 上自动分片数据报），或经 `AnyTLS` 的 sing-box UoT v2 发送。
    /// 底层隧道已关闭时返回 `false`。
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
