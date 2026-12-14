use super::*;
use crate::quic::build_server_config;
use bytes::Bytes;
use protocol::ALPN_PROTOCOL;
use protocol::auth::write_auth_request;
use protocol::frame::{FLAG_GAME_MODE, UdpFrame};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, TransportConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::collections::HashSet;
use std::sync::Mutex;
use std::sync::atomic::Ordering;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, UdpSocket};

#[derive(Debug)]
struct TestSkipVerify;
impl ServerCertVerifier for TestSkipVerify {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ED25519,
        ]
    }
}

async fn spawn_loopback_quic() -> (Endpoint, quinn::Connection, PathBuf) {
    spawn_loopback_with_loss(None).await
}

async fn spawn_loopback_with_loss(
    loss: Option<Arc<std::sync::atomic::AtomicU64>>,
) -> (Endpoint, quinn::Connection, PathBuf) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let data_path = std::env::temp_dir().join(format!(
        "game-accel-loopback-{}.json",
        store::generate_random_str(8)
    ));
    let (state, _) = AppState::load_or_init(InitParams {
        data_path: data_path.clone(),
        seed_token: "test-tok-loopback".to_string(),
        public_host: "127.0.0.1".to_string(),
        udp_port: 0,
        tcp_port: None,
        sni: "localhost".to_string(),
        insecure: true,
        initial_panel_pass: Some("testpass123".to_string()),
    })
    .unwrap();

    let server_cfg = build_server_config(None, None, "localhost", 0).unwrap();
    let server_ep = Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let server_addr = server_ep.local_addr().unwrap();

    // 在本地转发加密后的 QUIC 数据报。认证完成前计数器为 MAX，认证后双向按固定种子丢包。
    let server_addr = if let Some(drops) = loss.clone() {
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = relay.local_addr().unwrap();
        tokio::spawn(async move {
            let mut client = None;
            let mut seed = 17u32;
            let mut buf = vec![0; 65535];
            while let Ok((n, from)) = relay.recv_from(&mut buf).await {
                let to = if from == server_addr {
                    let Some(peer) = client else { continue };
                    peer
                } else {
                    if from != *client.get_or_insert(from) {
                        continue;
                    }
                    server_addr
                };
                if drops.load(Ordering::Relaxed) != u64::MAX {
                    seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                    if seed % 100 < 3 {
                        drops.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                }
                relay.send_to(&buf[..n], to).await.unwrap();
            }
        });
        addr
    } else {
        server_addr
    };

    let ep_bg = server_ep.clone();
    let st_bg = state.clone();
    tokio::spawn(async move {
        if let Some(inc) = ep_bg.accept().await
            && let Ok(conn) = inc.await
        {
            let _ = handle_connection(conn, st_bg, None, None).await;
        }
    });

    let mut tls = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TestSkipVerify))
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    let mut client_cfg = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
    let mut tp = TransportConfig::default();
    tp.datagram_receive_buffer_size(Some(1024 * 1024));
    tp.datagram_send_buffer_size(1024 * 1024);
    client_cfg.transport_config(Arc::new(tp));

    let mut client_ep = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client_ep.set_default_client_config(client_cfg);
    let conn = client_ep
        .connect(server_addr, "localhost")
        .unwrap()
        .await
        .unwrap();

    let (mut s, mut r) = conn.open_bi().await.unwrap();
    write_auth_request(&mut s, "test-tok-loopback")
        .await
        .unwrap();
    let _ = s.finish();
    assert_eq!(r.read_u8().await.unwrap(), AUTH_OK);

    if let Some(drops) = &loss {
        drops.store(0, Ordering::Relaxed);
    }
    (client_ep, conn, data_path)
}

#[tokio::test]
async fn game_udp_survives_three_percent_quic_loss() {
    let drops = Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX));
    let (ep, conn, path) = spawn_loopback_with_loss(Some(drops.clone())).await;
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = TargetAddr::Ip(echo.local_addr().unwrap());
    let echo_task = tokio::spawn(async move {
        let mut buf = [0; 128];
        while let Ok((n, peer)) = echo.recv_from(&mut buf).await {
            echo.send_to(&buf[..n], peer).await.unwrap();
        }
    });
    // 每秒 100 个游戏包。长测沿用同一连接，覆盖序号回绕和 NAT 空闲回收周期。
    let seconds = std::env::var("GACL_SOAK_SECONDS").map_or(3u64, |s| s.parse().unwrap());
    assert!((3..=72 * 3600).contains(&seconds));
    let mut tick = tokio::time::interval(Duration::from_millis(10));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut sent = 0u64;
    let mut received = 0u64;
    let mut last = None;
    let start = Instant::now();
    let mut progress = start;
    while start.elapsed() < Duration::from_secs(seconds) {
        tokio::select! {
            _ = tick.tick() => {
                assert!(progress.elapsed() < Duration::from_secs(2), "game replies stalled");
                let mut payload = [0;64];
                payload[..8].copy_from_slice(&sent.to_be_bytes());
                conn.send_datagram(UdpFrame::encode_parts(1, sent as u16, FLAG_GAME_MODE, &addr, &payload).unwrap()).unwrap();
                sent += 1;
            }
            raw = conn.read_datagram() => {
                let frame = UdpFrame::decode(raw.unwrap()).unwrap();
                let id = u64::from_be_bytes(frame.payload[..8].try_into().unwrap());
                assert!(id < sent);
                if last.is_none_or(|prev| id > prev) {
                    last = Some(id);
                    received += 1;
                    progress = Instant::now();
                }
            }
        }
    }
    let dropped = drops.load(Ordering::Relaxed);
    echo_task.abort();
    conn.close(0u32.into(), b"done");
    ep.close(0u32.into(), b"done");
    let _ = std::fs::remove_file(path);
    assert!(dropped > 0);
    assert!(
        received * 100 >= sent * 80,
        "only {received}/{sent} game replies"
    );
    eprintln!("game replies {received}/{sent}, injected QUIC drops {dropped}");
}

#[tokio::test]
async fn server_first_tcp_banner_zero_stall() {
    let (ep, conn, data_path) = spawn_loopback_quic().await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let _ = s.write_all(b"SSH-2.0-FastBanner\r\n").await;
            let _ = s.shutdown().await;
        }
    });

    let started = Instant::now();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    TargetAddr::Ip(target_addr)
        .write_tcp_open(&mut send)
        .await
        .unwrap();
    assert_eq!(recv.read_u8().await.unwrap(), AUTH_OK);

    let mut banner = vec![0u8; 64];
    let n = tokio::time::timeout(Duration::from_millis(120), recv.read(&mut banner))
        .await
        .expect("server-first banner must NOT stall on sniff timeout!")
        .unwrap()
        .unwrap();
    assert_eq!(&banner[..n], b"SSH-2.0-FastBanner\r\n");
    assert!(
        started.elapsed() < Duration::from_millis(120),
        "banner took {:?}, expected < 120ms",
        started.elapsed()
    );

    let _ = send.finish();
    conn.close(0u32.into(), b"done");
    ep.close(0u32.into(), b"done");
    let _ = std::fs::remove_file(&data_path);
}

#[tokio::test]
async fn hysteria2_auth_tcp_and_udp_end_to_end() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let data_path = std::env::temp_dir().join(format!(
        "game-accel-hy2-e2e-{}.json",
        store::generate_random_str(8)
    ));
    let (state, _) = AppState::load_or_init(InitParams {
        data_path: data_path.clone(),
        seed_token: "hy2-test-token-999".to_string(),
        public_host: "127.0.0.1".to_string(),
        udp_port: 8443,
        tcp_port: None,
        sni: "localhost".to_string(),
        insecure: true,
        initial_panel_pass: Some("testpass123".to_string()),
    })
    .unwrap();

    let server_cfg = build_server_config(None, None, "localhost", 0).unwrap();
    let server_ep = Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let server_addr = server_ep.local_addr().unwrap();

    let ep_bg = server_ep.clone();
    let st_bg = state.clone();
    tokio::spawn(async move {
        if let Some(inc) = ep_bg.accept().await
            && let Ok(conn) = inc.await
        {
            let _ = handle_connection(conn, st_bg, None, None).await;
        }
    });

    let mut tls = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TestSkipVerify))
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    let mut client_ep = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client_ep.set_default_client_config(ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).unwrap(),
    )));

    let conn = client_ep
        .connect(server_addr, "localhost")
        .unwrap()
        .await
        .unwrap();

    let (mut auth_send, mut auth_recv) = conn.open_bi().await.unwrap();
    let mut qpack = bytes::BytesMut::new();
    qpack.extend_from_slice(&[0x00, 0x00, 0xD4]);
    qpack.extend_from_slice(&[0x51, 0x05]);
    qpack.extend_from_slice(b"/auth");
    qpack.extend_from_slice(&[0x27, 0x06]);
    qpack.extend_from_slice(b"hysteria-auth");
    qpack.extend_from_slice(&[18]);
    qpack.extend_from_slice(b"hy2-test-token-999");

    let mut h3_frame = bytes::BytesMut::new();
    hy2::encode_varint(0x01, &mut h3_frame);
    hy2::encode_varint(qpack.len() as u64, &mut h3_frame);
    h3_frame.extend_from_slice(&qpack);
    auth_send.write_all(&h3_frame).await.unwrap();
    let _ = auth_send.finish();

    let resp_bytes = auth_recv.read_to_end(4096).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp_bytes);
    assert!(
        resp_str.contains("233"),
        "expected 233 auth ok, got {resp_str:?}"
    );
    assert!(
        resp_str.contains("hysteria-udp"),
        "expected hysteria-udp header"
    );

    let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = tcp_echo.accept().await {
            let mut buf = [0u8; 64];
            if let Ok(n) = s.read(&mut buf).await {
                let _ = s.write_all(&buf[..n]).await;
            }
        }
    });

    let (mut tcp_send, mut tcp_recv) = conn.open_bi().await.unwrap();
    let mut tcp_req = bytes::BytesMut::new();
    hy2::encode_varint(0x401, &mut tcp_req);
    let addr_s = tcp_addr.to_string();
    hy2::encode_varint(addr_s.len() as u64, &mut tcp_req);
    tcp_req.extend_from_slice(addr_s.as_bytes());
    hy2::encode_varint(0, &mut tcp_req);
    tcp_send.write_all(&tcp_req).await.unwrap();
    tcp_send.write_all(b"hello-hy2-tcp").await.unwrap();

    let status = tcp_recv.read_u8().await.unwrap();
    assert_eq!(status, 0x00, "hy2 tcp dial status must be OK");
    let msg_len = hy2::read_varint(&mut tcp_recv).await.unwrap();
    assert_eq!(msg_len, 0);
    let pad_len = hy2::read_varint(&mut tcp_recv).await.unwrap();
    assert_eq!(pad_len, 0);
    let mut echoed = [0u8; 13];
    tcp_recv.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"hello-hy2-tcp");

    let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_addr = udp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 256];
        if let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
            let _ = udp_echo.send_to(&buf[..n], peer).await;
        }
    });

    let mut dgram = bytes::BytesMut::new();
    dgram.extend_from_slice(&77u32.to_be_bytes());
    dgram.extend_from_slice(&1u16.to_be_bytes());
    dgram.extend_from_slice(&[0u8, 1u8]);
    let udp_s = udp_addr.to_string();
    hy2::encode_varint(udp_s.len() as u64, &mut dgram);
    dgram.extend_from_slice(udp_s.as_bytes());
    dgram.extend_from_slice(b"hello-hy2-udp");
    conn.send_datagram(dgram.freeze()).unwrap();

    let reply = tokio::time::timeout(Duration::from_secs(3), conn.read_datagram())
        .await
        .expect("udp reply timeout")
        .unwrap();
    assert_eq!(
        u32::from_be_bytes([reply[0], reply[1], reply[2], reply[3]]),
        77
    );
    assert!(reply.ends_with(b"hello-hy2-udp"));

    conn.close(0u32.into(), b"done");
    client_ep.close(0u32.into(), b"done");
    server_ep.close(0u32.into(), b"done");
    let _ = std::fs::remove_file(&data_path);
}

#[tokio::test]
async fn fast_open_pipelined_payload_and_failed_dial() {
    let (ep, conn, data_path) = spawn_loopback_quic().await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0u8; 64];
            if let Ok(n) = s.read(&mut buf).await {
                let _ = s.write_all(&buf[..n]).await;
            }
        }
    });

    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    TargetAddr::Ip(target_addr)
        .write_tcp_open(&mut send)
        .await
        .unwrap();
    send.write_all(b"client-hello").await.unwrap();
    assert_eq!(recv.read_u8().await.unwrap(), AUTH_OK);
    let mut echoed = [0u8; 12];
    recv.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"client-hello");

    let (mut send2, mut recv2) = conn.open_bi().await.unwrap();
    TargetAddr::Ip("127.0.0.1:1".parse().unwrap())
        .write_tcp_open(&mut send2)
        .await
        .unwrap();
    let _ = send2.write_all(b"doomed").await;
    assert_eq!(recv2.read_u8().await.unwrap(), AUTH_ERR);

    conn.close(0u32.into(), b"done");
    ep.close(0u32.into(), b"done");
    let _ = std::fs::remove_file(&data_path);
}

#[tokio::test]
async fn full_cone_nat_concurrent_creation_no_race() {
    let (ep, conn, data_path) = spawn_loopback_quic().await;

    let echo = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let echo_addr = echo.local_addr().unwrap();
    let seen_ports: Arc<Mutex<HashSet<u16>>> = Arc::new(Mutex::new(HashSet::new()));
    let seen_bg = seen_ports.clone();
    let echo_bg = echo.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = echo_bg.recv_from(&mut buf).await {
            seen_bg.lock().unwrap().insert(peer.port());
            let _ = echo_bg.send_to(&buf[..n], peer).await;
        }
    });

    for seq in 0u16..8 {
        let frame = UdpFrame {
            flow_id: 77,
            seq,
            flags: FLAG_GAME_MODE,
            addr: TargetAddr::Ip(echo_addr),
            payload: Bytes::from(format!("pkt-{seq}")),
        };
        conn.send_datagram(frame.encode().unwrap()).unwrap();
    }

    let mut received = HashSet::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while received.len() < 8 && Instant::now() < deadline {
        if let Ok(Ok(raw)) =
            tokio::time::timeout(Duration::from_millis(300), conn.read_datagram()).await
        {
            let f = UdpFrame::decode(raw).unwrap();
            assert_eq!(f.flow_id, 77);
            received.insert(String::from_utf8(f.payload.to_vec()).unwrap());
        }
    }
    assert_eq!(received.len(), 8, "all 8 UDP echo packets must return");
    assert_eq!(
        seen_ports.lock().unwrap().len(),
        1,
        "FullConeNat must create exactly ONE UDP socket under concurrent first-packet burst"
    );

    conn.close(0u32.into(), b"done");
    ep.close(0u32.into(), b"done");
    let _ = std::fs::remove_file(&data_path);
}

#[test]
fn panel_route_resolves_only_allowed_aliases() {
    let local: SocketAddr = "127.0.0.1:9090".parse().unwrap();
    let data_path = std::env::temp_dir().join(format!(
        "game-accel-panelroute-{}.json",
        store::generate_random_str(8)
    ));
    let (state, _) = AppState::load_or_init(InitParams {
        data_path: data_path.clone(),
        seed_token: "test-tok-route".to_string(),
        public_host: "203.0.113.10".to_string(),
        udp_port: 8443,
        tcp_port: None,
        sni: "node.example.com".to_string(),
        insecure: true,
        initial_panel_pass: None,
    })
    .unwrap();
    let route = PanelRoute {
        local_addr: local,
        state: state.clone(),
    };

    assert_eq!(
        route.resolve_target(&TargetAddr::Domain("panel.gacl.local".into(), 80)),
        Some(local)
    );
    assert_eq!(
        route.resolve_target(&TargetAddr::Domain("PANEL.GACL.LOCAL".into(), 9090)),
        Some(local)
    );
    assert_eq!(
        route.resolve_target(&TargetAddr::Ip("198.18.0.1:80".parse().unwrap())),
        Some(local)
    );
    assert_eq!(
        route.resolve_target(&TargetAddr::Domain("node.example.com".into(), 9090)),
        Some(local)
    );
    assert_eq!(
        route.resolve_target(&TargetAddr::Ip("203.0.113.10:9090".parse().unwrap())),
        Some(local)
    );

    assert_eq!(
        route.resolve_target(&TargetAddr::Domain("node.example.com".into(), 443)),
        None
    );
    assert_eq!(
        route.resolve_target(&TargetAddr::Domain("example.com".into(), 80)),
        None
    );
    assert_eq!(
        route.resolve_target(&TargetAddr::Ip("198.18.0.1:22".parse().unwrap())),
        None
    );

    state
        .update_node_settings(crate::store::UpdateNodeSettingsInput {
            public_host: "198.51.100.7".to_string(),
            udp_port: 8443,
            tcp_port: None,
            sni: "new.example.com".to_string(),
            insecure: true,
        })
        .unwrap();
    assert_eq!(
        route.resolve_target(&TargetAddr::Domain("new.example.com".into(), 9090)),
        Some(local)
    );
    assert_eq!(
        route.resolve_target(&TargetAddr::Ip("198.51.100.7:9090".parse().unwrap())),
        Some(local)
    );
    assert_eq!(
        route.resolve_target(&TargetAddr::Domain("node.example.com".into(), 9090)),
        None,
        "stale sni must no longer be routed to the panel"
    );

    let _ = std::fs::remove_file(&data_path);
}

#[tokio::test(flavor = "multi_thread")]
async fn anytls_server_v2_auth_tcp_uot_fallback_and_kick() {
    use crate::anytls::AnyTlsServerOptions;
    use crate::store::UpdateLinkInput;
    use bytes::BytesMut;
    use protocol::anytls::{
        CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_PSH, CMD_SERVER_SETTINGS, CMD_SETTINGS, CMD_SYN,
        CMD_SYNACK, CMD_UPDATE_PADDING_SCHEME, UOT_V2_MAGIC_HOST, UotRequest, decode_string_map,
        encode_auth_header, encode_frame, encode_string_map, encode_uot_packet, read_frame,
        read_uot_packet,
    };
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;

    let _ = rustls::crypto::ring::default_provider().install_default();

    let data_path = std::env::temp_dir().join(format!(
        "game-accel-anytls-srv-{}.json",
        store::generate_random_str(8)
    ));
    let (state, _) = AppState::load_or_init(InitParams {
        data_path: data_path.clone(),
        seed_token: "anytls-secret-token-42".to_string(),
        public_host: "127.0.0.1".to_string(),
        udp_port: 8443,
        tcp_port: Some(443),
        sni: "localhost".to_string(),
        insecure: true,
        initial_panel_pass: Some("testpass123".to_string()),
    })
    .unwrap();

    // 模拟 HTTP 回退后端（本地 Nginx 上的 Hugo 博客）
    let fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fb_addr = fb_listener.local_addr().unwrap();
    let fb_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = fb_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nFallback-Blog",
                    )
                    .await;
                let _ = s.shutdown().await;
            });
        }
    });

    let (certs, key) = load_or_generate_cert_key(None, None, "localhost").unwrap();
    let tcp_tls = build_tcp_tls_config(certs, key).unwrap();

    // 给 AnyTLS 服务端挑一个空闲的临时 TCP 端口
    let probe_sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let anytls_addr = probe_sock.local_addr().unwrap();
    drop(probe_sock);

    let srv_state = state.clone();
    let (_anytls_shutdown_tx, anytls_shutdown_rx) = tokio::sync::watch::channel(false);
    let srv_task = tokio::spawn(async move {
        let _ = anytls::run_anytls_server(AnyTlsServerOptions {
            listen: anytls_addr,
            tls_config: tcp_tls,
            state: srv_state,
            panel_route: None,
            fallback_addr: Some(fb_addr),
            masquerade_dir: None,
            shutdown_rx: anytls_shutdown_rx,
        })
        .await;
    });

    // 等到监听器开始接受 TCP
    for _ in 0..40 {
        if TcpStream::connect(anytls_addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let tls_client_cfg = Arc::new(
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(TestSkipVerify))
            .with_no_client_auth(),
    );
    let connector = TlsConnector::from(tls_client_cfg);

    // 1. 非 AnyTLS 的 HTTP 浏览器请求必须透明地回退到模拟的 Nginx
    {
        let tcp = TcpStream::connect(anytls_addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(
            text.contains("Fallback-Blog"),
            "expected Nginx fallback body, got {text:?}"
        );
    }

    // 2. 已认证的 AnyTLS v2 会话：设置、填充更新、心跳、TCP、UoT，以及踢下线
    let tcp = TcpStream::connect(anytls_addr).await.unwrap();
    let mut tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();

    let auth = encode_auth_header("anytls-secret-token-42", 30);
    tls.write_all(&auth).await.unwrap();

    // 发送故意对不上 padding-md5 的 cmdSettings，用来验证 cmdUpdatePaddingScheme
    let settings = encode_frame(
        CMD_SETTINGS,
        0,
        &encode_string_map(&[
            ("v", "2"),
            ("client", "test-anytls/0.1"),
            ("padding-md5", "00000000000000000000000000000000"),
        ]),
    )
    .unwrap();
    tls.write_all(&settings).await.unwrap();
    tls.flush().await.unwrap();

    let (h_pad, p_pad) = read_frame(&mut tls).await.unwrap();
    assert_eq!(h_pad.cmd, CMD_UPDATE_PADDING_SCHEME);
    assert!(String::from_utf8_lossy(&p_pad).contains("stop=8"));

    let (h_srv, p_srv) = read_frame(&mut tls).await.unwrap();
    assert_eq!(h_srv.cmd, CMD_SERVER_SETTINGS);
    assert_eq!(
        decode_string_map(&p_srv).get("v").map(String::as_str),
        Some("2")
    );

    // 2a. 心跳往返
    tls.write_all(&encode_frame(CMD_HEART_REQUEST, 42, &[]).unwrap())
        .await
        .unwrap();
    tls.flush().await.unwrap();
    let (h_hb, _) = read_frame(&mut tls).await.unwrap();
    assert_eq!(h_hb.cmd, CMD_HEART_RESPONSE);
    assert_eq!(h_hb.stream_id, 42);

    // 2b. 服务端先发的 TCP 横幅零停顿，外加空的 cmdSYNACK
    let banner_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let banner_addr = banner_srv.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = banner_srv.accept().await {
            let _ = s.write_all(b"SSH-2.0-AnyTlsBanner\r\n").await;
            let _ = s.shutdown().await;
        }
    });
    let started = Instant::now();
    tls.write_all(&encode_frame(CMD_SYN, 1, &[]).unwrap())
        .await
        .unwrap();
    let mut abuf = BytesMut::new();
    TargetAddr::Ip(banner_addr).encode_into(&mut abuf).unwrap();
    tls.write_all(&encode_frame(CMD_PSH, 1, &abuf).unwrap())
        .await
        .unwrap();
    tls.flush().await.unwrap();

    let mut got_synack = false;
    let mut got_banner = Vec::new();
    loop {
        let (h, p) = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut tls))
            .await
            .expect("banner stream timed out")
            .unwrap();
        assert_eq!(h.stream_id, 1);
        match h.cmd {
            CMD_SYNACK => {
                assert!(p.is_empty(), "expected empty SYNACK ok");
                got_synack = true;
            }
            CMD_PSH => got_banner.extend_from_slice(&p),
            protocol::anytls::CMD_FIN => break,
            other => panic!("unexpected cmd {other}"),
        }
    }
    assert!(got_synack);
    assert_eq!(&got_banner, b"SSH-2.0-AnyTlsBanner\r\n");
    assert!(started.elapsed() < Duration::from_millis(500));

    // 2c. TCP 拨号失败时，用非空的 cmdSYNACK 报告错误
    tls.write_all(&encode_frame(CMD_SYN, 2, &[]).unwrap())
        .await
        .unwrap();
    let mut bad_buf = BytesMut::new();
    TargetAddr::Ip("127.0.0.1:1".parse().unwrap())
        .encode_into(&mut bad_buf)
        .unwrap();
    tls.write_all(&encode_frame(CMD_PSH, 2, &bad_buf).unwrap())
        .await
        .unwrap();
    tls.flush().await.unwrap();
    let (h_err, p_err) = read_frame(&mut tls).await.unwrap();
    assert_eq!(h_err.cmd, CMD_SYNACK);
    assert_eq!(h_err.stream_id, 2);
    assert!(!p_err.is_empty(), "failed dial must carry error text");
    // 排空流 2 的服务端 FIN
    let (h_fin, _) = read_frame(&mut tls).await.unwrap();
    assert_eq!(h_fin.cmd, protocol::anytls::CMD_FIN);
    assert_eq!(h_fin.stream_id, 2);

    // 2d. UDP-over-TCP v2 的全锥 UDP 回显
    let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_addr = udp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 256];
        if let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
            let _ = udp_echo.send_to(&buf[..n], peer).await;
        }
    });

    tls.write_all(&encode_frame(CMD_SYN, 3, &[]).unwrap())
        .await
        .unwrap();
    let mut uot_init = BytesMut::new();
    TargetAddr::Domain(UOT_V2_MAGIC_HOST.to_string(), 0)
        .encode_into(&mut uot_init)
        .unwrap();
    let uot_req = UotRequest {
        is_connect: false,
        destination: TargetAddr::Ip("0.0.0.0:0".parse().unwrap()),
    };
    uot_init.extend_from_slice(&uot_req.encode().unwrap());
    uot_init.extend_from_slice(
        &encode_uot_packet(false, &TargetAddr::Ip(udp_addr), b"hello-anytls-uot").unwrap(),
    );
    tls.write_all(&encode_frame(CMD_PSH, 3, &uot_init).unwrap())
        .await
        .unwrap();
    tls.flush().await.unwrap();

    let (h_usyn, p_usyn) = read_frame(&mut tls).await.unwrap();
    assert_eq!(h_usyn.cmd, CMD_SYNACK);
    assert_eq!(h_usyn.stream_id, 3);
    assert!(p_usyn.is_empty());

    let (h_udata, p_udata) = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut tls))
        .await
        .expect("UoT echo timeout")
        .unwrap();
    assert_eq!(h_udata.cmd, CMD_PSH);
    assert_eq!(h_udata.stream_id, 3);
    let mut cur = std::io::Cursor::new(p_udata);
    let (got_src, got_payload) = read_uot_packet(
        &mut cur,
        false,
        &TargetAddr::Ip("0.0.0.0:0".parse().unwrap()),
    )
    .await
    .unwrap();
    assert_eq!(got_src, TargetAddr::Ip(udp_addr));
    assert_eq!(got_payload.as_ref(), b"hello-anytls-uot");

    // 2e. 管理端禁用必须立刻踢掉正在活动的 AnyTLS TLS 会话
    let link_id = state.list_links()[0].id.clone();
    state
        .update_link(
            &link_id,
            UpdateLinkInput {
                name: None,
                enabled: Some(false),
                game_dup: None,
                traffic_limit_gb: None,
                expire_at: None,
            },
        )
        .unwrap();
    let kicked = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut tls))
        .await
        .expect("kicked session must close promptly");
    assert!(
        kicked.is_err(),
        "disabled link must terminate AnyTLS TLS session"
    );

    srv_task.abort();
    fb_task.abort();
    let _ = std::fs::remove_file(&data_path);
    let _ = std::fs::remove_file(data_path.with_file_name("access.log"));
}

/// 验收测试：Windows 上 `SIO_UDP_CONNRESET = FALSE`，以及服务端 `FullConeNat` 在连续
/// `recv_from` 出错后重建：
/// - 发往已关闭的本地 UDP 端口不会用 10054 污染 NAT 套接字；
/// - 零星的可恢复错误（少于 `MAX_CONSECUTIVE_RECV_ERRORS`）保持同一只套接字；
/// - 持续的连续错误（达到 `MAX_CONSECUTIVE_RECV_ERRORS`）会结束 `recv_task`，即使
///   发出的数据报还在刷新 `last_active`；紧接着的下一个数据报会重建一只新的 NAT 套接字，并恢复应答。
#[tokio::test]
async fn full_cone_nat_sporadic_errors_keep_socket_and_sustained_errors_rebuild_and_recover() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let data_path = std::env::temp_dir().join(format!(
        "game-accel-nat-rebuild-{}.json",
        store::generate_random_str(8)
    ));
    let (state, _) = AppState::load_or_init(InitParams {
        data_path: data_path.clone(),
        seed_token: "nat-rebuild-tok".to_string(),
        public_host: "127.0.0.1".to_string(),
        udp_port: 0,
        tcp_port: None,
        sni: "localhost".to_string(),
        insecure: true,
        initial_panel_pass: Some("testpass123".to_string()),
    })
    .unwrap();

    let server_cfg = build_server_config(None, None, "localhost", 0).unwrap();
    let server_ep = Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let server_addr = server_ep.local_addr().unwrap();

    let (srv_conn_tx, srv_conn_rx) = tokio::sync::oneshot::channel();
    let ep_bg = server_ep.clone();
    tokio::spawn(async move {
        if let Some(inc) = ep_bg.accept().await
            && let Ok(conn) = inc.await
        {
            let _ = srv_conn_tx.send(conn);
        }
    });

    let mut tls = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TestSkipVerify))
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    let mut client_cfg = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
    let mut tp = TransportConfig::default();
    tp.datagram_receive_buffer_size(Some(1024 * 1024));
    tp.datagram_send_buffer_size(1024 * 1024);
    client_cfg.transport_config(Arc::new(tp));

    let mut client_ep = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client_ep.set_default_client_config(client_cfg);
    let client_conn = client_ep
        .connect(server_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let srv_conn = srv_conn_rx.await.unwrap();

    let ticket = state.authenticate_token("nat-rebuild-tok").unwrap();
    let ctx = Arc::new(StreamContext {
        counters: ticket.counters,
        state: state.clone(),
        link_id: ticket.link_id,
        link_name: ticket.link_name,
        client_ip: "127.0.0.1".to_string(),
        panel_route: None,
    });
    let pacer = UdpDupPacer::spawn(srv_conn.clone());
    let nat = FullConeNat::new(srv_conn.clone(), pacer, ctx);

    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let mut buf = [0u8; 256];
        while let Ok((n, peer)) = echo.recv_from(&mut buf).await {
            let _ = echo.send_to(&buf[..n], peer).await;
        }
    });
    let closed_udp_addr = {
        let tmp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        tmp.local_addr().unwrap()
    };

    let flow_id: u16 = 9;
    let send_pkt = |seq: u16, dst: SocketAddr, msg: &'static [u8]| {
        UdpFrame {
            flow_id,
            seq,
            flags: FLAG_GAME_MODE,
            addr: TargetAddr::Ip(dst),
            payload: Bytes::from_static(msg),
        }
        .encode()
        .unwrap()
    };

    // 1. 轰已关闭的 UDP 端口，再注入零星错误（3 次，少于 8 次）：同一只套接字，应答仍然正常
    nat.set_injected_recv_errors(3);
    for seq in 0u16..10 {
        nat.handle_datagram(send_pkt(seq, closed_udp_addr, b"dead"))
            .await
            .unwrap();
    }
    let port1 = nat.local_port_of_flow(flow_id).expect("flow created");
    nat.handle_datagram(send_pkt(10, echo_addr, b"ok-after-sporadic"))
        .await
        .unwrap();
    let raw1 = tokio::time::timeout(Duration::from_secs(2), client_conn.read_datagram())
        .await
        .expect("sporadic errors must not kill NAT replies")
        .unwrap();
    assert_eq!(
        &UdpFrame::decode(raw1).unwrap().payload[..],
        b"ok-after-sporadic"
    );
    assert_eq!(
        nat.local_port_of_flow(flow_id),
        Some(port1),
        "sporadic errors must NOT rebuild the NAT socket"
    );

    // 2. 发送还在继续时，连续错误达到 `MAX_CONSECUTIVE_RECV_ERRORS`：
    nat.set_injected_recv_errors(protocol::udp::MAX_CONSECUTIVE_RECV_ERRORS);
    nat.handle_datagram(send_pkt(11, echo_addr, b"wake-rx"))
        .await
        .unwrap();
    for _ in 0..100 {
        if !nat.is_flow_alive(flow_id) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        !nat.is_flow_alive(flow_id),
        "sustained recv errors must exit recv_task"
    );

    // 3. 下一个发出的数据报重建 NAT 会话，并恢复回显应答
    while tokio::time::timeout(Duration::from_millis(2), client_conn.read_datagram())
        .await
        .is_ok()
    {}
    nat.handle_datagram(send_pkt(12, echo_addr, b"recovered-after-rebuild"))
        .await
        .unwrap();
    let port2 = nat.local_port_of_flow(flow_id).expect("flow rebuilt");
    assert!(nat.is_flow_alive(flow_id));
    let raw2 = tokio::time::timeout(Duration::from_secs(2), client_conn.read_datagram())
        .await
        .expect("rebuilt NAT session must restore reply delivery")
        .unwrap();
    assert_eq!(
        &UdpFrame::decode(raw2).unwrap().payload[..],
        b"recovered-after-rebuild"
    );
    let _ = port2;

    echo_task.abort();
    client_conn.close(0u32.into(), b"done");
    srv_conn.close(0u32.into(), b"done");
    client_ep.close(0u32.into(), b"done");
    server_ep.close(0u32.into(), b"done");
    let _ = std::fs::remove_file(&data_path);
}

/// 验收测试：服务端打开 `--brutal-mbps`，HTTP/3-over-UDP 的批量下载和游戏 UDP
/// 同时走外层 UDP QUIC 车道（`udp_conn`）时，服务端的 UDP 车道从开始到结束
/// 都不可逆地钉在 BBR（`ServerLaneCc::PinnedBbr`）上，专用 TCP 车道（`tcp_conn`）
/// 则使用 Brutal（`ServerLaneCc::TcpBrutal`）。
#[tokio::test(flavor = "multi_thread")]
async fn udp_lane_stays_pinned_to_bbr_during_concurrent_h3_download_and_game_udp() {
    exercise_udp_lanes(true).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "unpaced UDP burst pressure test; run explicitly with --ignored --nocapture"]
async fn udp_lane_unpaced_burst_pressure() {
    exercise_udp_lanes(false).await;
}

async fn exercise_udp_lanes(paced: bool) {
    use protocol::brutal::{ServerLaneCc, inspect_server_conn_cc};

    let _ = rustls::crypto::ring::default_provider().install_default();
    let data_path = std::env::temp_dir().join(format!(
        "game-accel-brutal-lanes-{}.json",
        store::generate_random_str(8)
    ));
    let (state, _) = AppState::load_or_init(InitParams {
        data_path: data_path.clone(),
        seed_token: "lane-cc-tok".to_string(),
        public_host: "127.0.0.1".to_string(),
        udp_port: 0,
        tcp_port: None,
        sni: "localhost".to_string(),
        insecure: true,
        initial_panel_pass: Some("testpass123".to_string()),
    })
    .unwrap();

    // 在服务端监听器上打开 `--brutal-mbps 200`。
    let server_cfg = build_server_config(None, None, "localhost", 200).unwrap();
    let server_ep = Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let server_addr = server_ep.local_addr().unwrap();

    let srv_conns: Arc<Mutex<Vec<quinn::Connection>>> = Arc::new(Mutex::new(Vec::new()));
    let srv_conns_bg = srv_conns.clone();
    let ep_bg = server_ep.clone();
    let st_bg = state.clone();
    let accept_task = tokio::spawn(async move {
        while let Some(inc) = ep_bg.accept().await {
            let st = st_bg.clone();
            let bag = srv_conns_bg.clone();
            tokio::spawn(async move {
                if let Ok(conn) = inc.await {
                    bag.lock().unwrap().push(conn.clone());
                    let _ = handle_connection(conn, st, None, None).await;
                }
            });
        }
    });

    let build_lane_cfg = |is_udp_lane: bool| -> ClientConfig {
        let mut tls = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(TestSkipVerify))
            .with_no_client_auth();
        tls.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
        let mut cfg = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
        let mut tp = TransportConfig::default();
        if is_udp_lane {
            tp.datagram_receive_buffer_size(Some(1024 * 1024));
            tp.datagram_send_buffer_size(128 * 1024);
        } else {
            // 对应 `client::quic::build_client_config(..., is_udp_lane = false, ...)`。
            tp.datagram_receive_buffer_size(None);
        }
        cfg.transport_config(Arc::new(tp));
        cfg
    };

    let mut tcp_ep = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    tcp_ep.set_default_client_config(build_lane_cfg(false));
    let mut udp_ep = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    udp_ep.set_default_client_config(build_lane_cfg(true));

    let tcp_conn = tcp_ep
        .connect(server_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut ts, mut tr) = tcp_conn.open_bi().await.unwrap();
    write_auth_request(&mut ts, "lane-cc-tok").await.unwrap();
    let _ = ts.finish();
    assert_eq!(tr.read_u8().await.unwrap(), AUTH_OK);

    let udp_conn = udp_ep
        .connect(server_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut us, mut ur) = udp_conn.open_bi().await.unwrap();
    write_auth_request(&mut us, "lane-cc-tok").await.unwrap();
    let _ = us.finish();
    assert_eq!(ur.read_u8().await.unwrap(), AUTH_OK);

    let (srv_tcp_conn, srv_udp_conn) = {
        let guard = srv_conns.lock().unwrap();
        assert_eq!(guard.len(), 2);
        let tcp = guard
            .iter()
            .find(|c| c.max_datagram_size().is_none())
            .unwrap()
            .clone();
        let udp = guard
            .iter()
            .find(|c| c.max_datagram_size().is_some())
            .unwrap()
            .clone();
        (tcp, udp)
    };
    assert_eq!(
        inspect_server_conn_cc(&srv_tcp_conn),
        ServerLaneCc::TcpBrutal
    );
    assert_eq!(
        inspect_server_conn_cc(&srv_udp_conn),
        ServerLaneCc::PinnedBbr
    );

    // 后端 1：模拟的 HTTP/3 UDP 443 服务器，猛发大约 4 MB、每包 1000 字节的下载包。
    let h3_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let h3_addr = h3_srv.local_addr().unwrap();
    let h3_task = tokio::spawn(async move {
        let mut req = [0u8; 64];
        let (_, peer) = h3_srv.recv_from(&mut req).await.unwrap();
        let chunk = [0x5Au8; 1000];
        let mut sent = 0;
        let start = Instant::now();
        for i in 0..4000 {
            if paced && i % 8 == 0 {
                // 按墙钟目标时间节拍（约 4 MB/s，总时长 1 秒），
                // 避免 Windows 默认 15.6ms 时钟粒度把 2ms interval 放大成 7.8 秒导致超时。
                let target = start + Duration::from_millis((i as u64 / 8) * 2);
                if let Some(wait) = target.checked_duration_since(Instant::now()) {
                    tokio::time::sleep(wait).await;
                }
            }
            assert_eq!(h3_srv.send_to(&chunk, peer).await.unwrap(), chunk.len());
            sent += 1;
            if !paced && i % 64 == 0 {
                tokio::task::yield_now().await;
            }
        }
        (sent, start, Instant::now())
    });

    // 后端 2：游戏 UDP 服务器，同时回显 64 字节的小游戏帧。
    let game_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let game_addr = game_srv.local_addr().unwrap();
    let game_task = tokio::spawn(async move {
        let mut buf = [0u8; 128];
        while let Ok((n, peer)) = game_srv.recv_from(&mut buf).await {
            let _ = game_srv.send_to(&buf[..n], peer).await;
        }
    });

    // 接收端同时排空 HTTP/3 UDP 下载（流 1）和游戏 UDP 应答（流 2），
    // 并持续断言 `srv_udp_conn` 从不离开 `PinnedBbr`。
    let udp_rx_conn = udp_conn.clone();
    let srv_udp_watch = srv_udp_conn.clone();
    let srv_tcp_watch = srv_tcp_conn.clone();
    const SAMPLE_COUNT: u16 = 160;
    let clock_start = Instant::now();
    let rx_collector = tokio::spawn(async move {
        let mut h3_bytes = 0usize;
        let mut game_replies = HashSet::new();
        let mut latencies = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline
            && (h3_bytes < 4_000_000 || game_replies.len() < usize::from(SAMPLE_COUNT))
        {
            assert_eq!(
                inspect_server_conn_cc(&srv_udp_watch),
                ServerLaneCc::PinnedBbr,
                "server UDP lane must stay on BBR during concurrent HTTP/3 download + game UDP"
            );
            assert_eq!(
                inspect_server_conn_cc(&srv_tcp_watch),
                ServerLaneCc::TcpBrutal
            );
            if let Ok(Ok(raw)) =
                tokio::time::timeout(Duration::from_millis(50), udp_rx_conn.read_datagram()).await
            {
                let f = UdpFrame::decode(raw).unwrap();
                if f.flow_id == 1 {
                    h3_bytes += f.payload.len();
                } else if f.flow_id == 2 && game_replies.insert(f.payload[0]) {
                    let sent_us = u64::from_be_bytes(f.payload[1..9].try_into().unwrap());
                    latencies.push(
                        clock_start
                            .elapsed()
                            .as_micros()
                            .saturating_sub(sent_us as u128),
                    );
                }
            }
        }
        (h3_bytes, game_replies, latencies)
    });

    // 在流 1 上触发 HTTP/3 UDP 下载，同时在流 2 上发送并发的游戏 UDP 帧
    udp_conn
        .send_datagram(
            UdpFrame {
                flow_id: 1,
                seq: 0,
                flags: 0,
                addr: TargetAddr::Ip(h3_addr),
                payload: Bytes::from_static(b"GET-H3-BULK"),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();

    let game_start = Instant::now();
    for seq in 0u16..SAMPLE_COUNT {
        let mut payload = vec![seq as u8; 64];
        payload[1..9].copy_from_slice(&(clock_start.elapsed().as_micros() as u64).to_be_bytes());
        udp_conn
            .send_datagram(
                UdpFrame {
                    flow_id: 2,
                    seq,
                    flags: FLAG_GAME_MODE,
                    addr: TargetAddr::Ip(game_addr),
                    payload: Bytes::from(payload),
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        assert_eq!(
            inspect_server_conn_cc(&srv_udp_conn),
            ServerLaneCc::PinnedBbr,
            "server UDP lane switched away from BBR on tick {seq}"
        );
        tokio::time::sleep_until(
            (game_start + Duration::from_millis(5 * u64::from(seq + 1))).into(),
        )
        .await;
    }

    let game_end = Instant::now();
    let (h3_bytes, replies, mut latencies) = rx_collector.await.unwrap();
    latencies.sort_unstable();
    if !latencies.is_empty() {
        let percentile = |p: usize| latencies[(latencies.len() * p).div_ceil(100) - 1];
        eprintln!(
            "small_udp_samples={} p95_us={} p99_us={}",
            latencies.len(),
            percentile(95),
            percentile(99)
        );
    }
    let (sent, bulk_start, bulk_end) = tokio::time::timeout(Duration::from_secs(2), h3_task)
        .await
        .unwrap()
        .unwrap();
    let overlap = game_end
        .min(bulk_end)
        .saturating_duration_since(game_start.max(bulk_start));
    let counters = state.live.iter().next().unwrap().value().clone();
    let received = counters.bulk_udp_received.load(Ordering::Relaxed);
    let accepted = counters.bulk_quic_accepted.load(Ordering::Relaxed);
    let game_replies = replies.len();
    eprintln!(
        "paced={paced} backend_sent={sent} nat_received={received} quic_accepted={accepted} client_received={} small_replies={game_replies}/{SAMPLE_COUNT} overlap={overlap:?}",
        h3_bytes / 1000
    );
    assert_eq!(
        inspect_server_conn_cc(&srv_udp_conn),
        ServerLaneCc::PinnedBbr
    );
    assert_eq!(
        inspect_server_conn_cc(&srv_tcp_conn),
        ServerLaneCc::TcpBrutal
    );

    game_task.abort();
    accept_task.abort();
    tcp_conn.close(0u32.into(), b"done");
    udp_conn.close(0u32.into(), b"done");
    tcp_ep.close(0u32.into(), b"done");
    udp_ep.close(0u32.into(), b"done");
    server_ep.close(0u32.into(), b"done");
    let _ = std::fs::remove_file(&data_path);
    assert!(overlap > Duration::ZERO);
    assert!(sent >= received && received >= accepted && accepted * 1000 >= h3_bytes as u64);
    assert!(
        h3_bytes >= 512 * 1024,
        "expected heavy HTTP/3 UDP download volume, got {h3_bytes} B"
    );
    assert!(
        game_replies >= usize::from(SAMPLE_COUNT / 2),
        "expected concurrent game UDP replies, got {game_replies}"
    );
}

/// 验收测试：
/// 1) 空闲或容量导致的 NAT 清退会真的中止 `recv_task` 并释放底层操作系统 UDP
///    套接字（`Weak<UdpSocket>::upgrade() == None`，而且这个操作系统端口能立刻重新绑定），
///    即使从来没有应答来唤醒 `recv_from`；
/// 2) 无论是死套接字重建，还是同一 `flow_id` 空闲清退后再创建，
///    下行 `tx_seq` 都严格单调，这样客户端真正的 `DedupWindow`（已经见过 `0..=104`）
///    会接受重建后的第一个包（`#105`），不会有包被误当成重复丢掉。
#[tokio::test]
async fn full_cone_nat_eviction_releases_socket_and_rebuild_keeps_tx_seq_continuous() {
    use protocol::dedup::DedupWindow;
    use protocol::unix_now_secs;

    let _ = rustls::crypto::ring::default_provider().install_default();
    let data_path = std::env::temp_dir().join(format!(
        "game-accel-nat-lifecycle-{}.json",
        store::generate_random_str(8)
    ));
    let (state, _) = AppState::load_or_init(InitParams {
        data_path: data_path.clone(),
        seed_token: "nat-lifecycle-tok".to_string(),
        public_host: "127.0.0.1".to_string(),
        udp_port: 0,
        tcp_port: None,
        sni: "localhost".to_string(),
        insecure: true,
        initial_panel_pass: Some("testpass123".to_string()),
    })
    .unwrap();

    let server_cfg = build_server_config(None, None, "localhost", 0).unwrap();
    let server_ep = Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let server_addr = server_ep.local_addr().unwrap();

    let (srv_conn_tx, srv_conn_rx) = tokio::sync::oneshot::channel();
    let ep_bg = server_ep.clone();
    tokio::spawn(async move {
        if let Some(inc) = ep_bg.accept().await
            && let Ok(conn) = inc.await
        {
            let _ = srv_conn_tx.send(conn);
        }
    });

    let mut tls = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TestSkipVerify))
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    let mut client_cfg = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
    let mut tp = TransportConfig::default();
    tp.datagram_receive_buffer_size(Some(1024 * 1024));
    tp.datagram_send_buffer_size(1024 * 1024);
    client_cfg.transport_config(Arc::new(tp));

    let mut client_ep = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client_ep.set_default_client_config(client_cfg);
    let client_conn = client_ep
        .connect(server_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let srv_conn = srv_conn_rx.await.unwrap();

    let ticket = state.authenticate_token("nat-lifecycle-tok").unwrap();
    let ctx = Arc::new(StreamContext {
        counters: ticket.counters,
        state: state.clone(),
        link_id: ticket.link_id,
        link_name: ticket.link_name,
        client_ip: "127.0.0.1".to_string(),
        panel_route: None,
    });
    let pacer = UdpDupPacer::spawn(srv_conn.clone());
    let nat = FullConeNat::new(srv_conn.clone(), pacer, ctx);

    // 第一部分：停在 `recv_from` 里的沉默流，空闲清退时必须丢掉它的操作系统套接字
    let silent_sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let silent_addr = silent_sink.local_addr().unwrap();
    let silent_flow: u16 = 41;
    nat.handle_datagram(
        UdpFrame {
            flow_id: silent_flow,
            seq: 0,
            flags: 0,
            addr: TargetAddr::Ip(silent_addr),
            payload: Bytes::from_static(b"one-way-no-reply"),
        }
        .encode()
        .unwrap(),
    )
    .await
    .unwrap();
    let weak_sock = nat
        .socket_weak_of_flow(silent_flow)
        .expect("silent flow created");
    let evicted_port = nat.local_port_of_flow(silent_flow).unwrap();
    assert!(weak_sock.upgrade().is_some());

    // 模拟空闲到期，没有任何入站 UDP 包来唤醒 `recv_from`。
    nat.reap_expired_at(unix_now_secs() + 1000);
    for _ in 0..50 {
        if weak_sock.upgrade().is_none() {
            break;
        }
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        weak_sock.upgrade().is_none(),
        "evicted NatEntry leaked its UdpSocket via recv_task strong reference"
    );
    // 操作系统层面的证明：这个本地 UDP 端口现在可以重新绑定。
    let rebound = std::net::UdpSocket::bind(("127.0.0.1", evicted_port));
    assert!(
        rebound.is_ok(),
        "OS UDP port {evicted_port} was not released after NAT eviction: {:?}",
        rebound.err()
    );
    drop(rebound);
    drop(silent_sink);

    // 第二部分：套接字重建和清退之后，`tx_seq` 穿过客户端 DedupWindow 仍然连续
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let mut buf = [0u8; 256];
        while let Ok((n, peer)) = echo.recv_from(&mut buf).await {
            let _ = echo.send_to(&buf[..n], peer).await;
        }
    });

    let flow_id: u16 = 77;
    // 和客户端 `tun_mode.rs`、`socks5.rs` 按 `flow_id` 用的是同一个去重器。
    let mut client_dedup = DedupWindow::new();

    let send_and_recv_deduped = |seq: u16, msg: String| {
        UdpFrame {
            flow_id,
            seq,
            flags: FLAG_GAME_MODE,
            addr: TargetAddr::Ip(echo_addr),
            payload: Bytes::from(msg),
        }
        .encode()
        .unwrap()
    };

    // 交换 105 个包（`0..105`），让客户端 `DedupWindow` 把 `max_seq` 推进到 `104`
    // （远低于 `RESET_DISTANCE = 1024`；以前重置回 `0` 会黑洞掉 105 个包）。
    for seq in 0u16..105 {
        let expected = format!("pre-{seq}");
        nat.handle_datagram(send_and_recv_deduped(seq, expected.clone()))
            .await
            .unwrap();
        let delivered = loop {
            let raw = tokio::time::timeout(Duration::from_secs(2), client_conn.read_datagram())
                .await
                .expect("pre-rebuild reply timeout")
                .unwrap();
            let f = UdpFrame::decode(raw).unwrap();
            if f.flow_id == flow_id && client_dedup.check_and_insert(f.seq) {
                break f;
            }
        };
        assert_eq!(delivered.seq, seq);
        assert_eq!(&delivered.payload[..], expected.as_bytes());
    }

    // 触发持续的接收错误：NAT 套接字死亡，下一个包到来时重建。
    nat.set_injected_recv_errors(protocol::udp::MAX_CONSECUTIVE_RECV_ERRORS);
    nat.handle_datagram(send_and_recv_deduped(105, "trigger-abort".to_string()))
        .await
        .unwrap();
    for _ in 0..100 {
        if !nat.is_flow_alive(flow_id) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!nat.is_flow_alive(flow_id));
    // 把中止之前可能残留的节拍副本，通过 `client_dedup` 排掉。
    while let Ok(Ok(raw)) =
        tokio::time::timeout(Duration::from_millis(15), client_conn.read_datagram()).await
    {
        let f = UdpFrame::decode(raw).unwrap();
        if f.flow_id == flow_id {
            let _ = client_dedup.check_and_insert(f.seq);
        }
    }

    // 重建后再发 10 个包：每一个（从第一个包开始）
    // 都必须通过 `client_dedup.check_and_insert(f.seq)`，不能有一次误判成重复。
    for idx in 0u16..10 {
        let up_seq = 106 + idx;
        let expected = format!("post-rebuild-{idx}");
        nat.handle_datagram(send_and_recv_deduped(up_seq, expected.clone()))
            .await
            .unwrap();
        let delivered = loop {
            let raw = tokio::time::timeout(Duration::from_millis(500), client_conn.read_datagram())
                .await
                .unwrap_or_else(|_| {
                    panic!("post-rebuild packet #{idx} was dropped by client DedupWindow!")
                })
                .unwrap();
            let f = UdpFrame::decode(raw).unwrap();
            if f.flow_id == flow_id && client_dedup.check_and_insert(f.seq) {
                break f;
            }
        };
        assert!(
            delivered.seq >= 105 + idx,
            "expected continuous tx_seq >= {}, got {}",
            105 + idx,
            delivered.seq
        );
        assert_eq!(&delivered.payload[..], expected.as_bytes());
    }

    // 再验证：空闲清退，以及超过 4096 条其他流碰过这张表时，这个 `flow_id` 没有
    // `NatEntry`，它的下行 `tx_seq` 仍然保留（不会重置成 0，也不会丢掉 105 个包）。
    nat.reap_expired_at(unix_now_secs() + 1000);
    assert!(!nat.has_entry(flow_id));
    for other_fid in 1000u16..6000u16 {
        let _ = nat.advance_tx_seq_for_test(other_fid);
    }
    while let Ok(Ok(raw)) =
        tokio::time::timeout(Duration::from_millis(15), client_conn.read_datagram()).await
    {
        let f = UdpFrame::decode(raw).unwrap();
        if f.flow_id == flow_id {
            let _ = client_dedup.check_and_insert(f.seq);
        }
    }
    nat.handle_datagram(send_and_recv_deduped(
        120,
        "post-evict-and-5000-flows".to_string(),
    ))
    .await
    .unwrap();
    let after_evict = loop {
        let raw = tokio::time::timeout(Duration::from_millis(500), client_conn.read_datagram())
            .await
            .expect("post-eviction reply after >4096 flows was dropped by client DedupWindow!")
            .unwrap();
        let f = UdpFrame::decode(raw).unwrap();
        if f.flow_id == flow_id && client_dedup.check_and_insert(f.seq) {
            break f;
        }
    };
    assert_eq!(&after_evict.payload[..], b"post-evict-and-5000-flows");

    // 第三部分：`recv_task` 因错误正常退出并从 `entries` 里删掉自己的 `NatEntry` 之后，
    // `FlowMeta` 里的上游 `DedupWindow` 必须还在，这样重建后立刻到达的游戏模式
    // 迟到副本不会被转发给游戏服务器两次。
    let game_target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let game_target_addr = game_target.local_addr().unwrap();
    let received_by_game: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let received_bg = received_by_game.clone();
    let game_target_task = tokio::spawn(async move {
        let mut buf = [0u8; 256];
        loop {
            // 注意：回显到刚刚关掉的重建前 NAT 端口，会在这只普通测试套接字上触发 Windows 10054，
            // 所以接收要跨过这些暂时错误继续进行。
            if let Ok((n, peer)) = game_target.recv_from(&mut buf).await {
                received_bg.lock().unwrap().push(buf[..n].to_vec());
                let _ = game_target.send_to(&buf[..n], peer).await;
            }
        }
    });

    let dup_flow: u16 = 88;
    let make_game_pkt = |seq: u16, msg: &'static [u8]| {
        UdpFrame {
            flow_id: dup_flow,
            seq,
            flags: FLAG_GAME_MODE,
            addr: TargetAddr::Ip(game_target_addr),
            payload: Bytes::from_static(msg),
        }
        .encode()
        .unwrap()
    };

    // 1) 原来的游戏包 `seq = 50` 到达并被转发一次；同时注入持续的接收错误，
    //    让 `recv_task` 退出并从 `nat.entries` 里删掉 `dup_flow`。
    nat.set_injected_recv_errors(protocol::udp::MAX_CONSECUTIVE_RECV_ERRORS);
    nat.handle_datagram(make_game_pkt(50, b"game-shot-50"))
        .await
        .unwrap();
    for _ in 0..100 {
        if !nat.has_entry(dup_flow) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        !nat.has_entry(dup_flow),
        "recv_task must have removed its own NatEntry before rebuild"
    );

    // 让这条没有套接字的流，比 5000 条新的、还没过期的上游记录更老。
    // 走套接字注册路径，但不要分配成千上万个操作系统套接字。
    let later = unix_now_secs() + 1;
    for fid in 1000..6000 {
        nat.register_upstream_flow_for_test(fid, later);
    }

    // 2) `NatEntry` 被删掉之后，迟到的双发副本 `seq = 50` 到达，后面跟着新包 `seq = 51`。
    //    重建后的流必须丢掉重复的 `seq = 50`，并转发 `seq = 51`。
    nat.handle_datagram(make_game_pkt(50, b"game-shot-50"))
        .await
        .unwrap();
    nat.handle_datagram(make_game_pkt(51, b"game-shot-51"))
        .await
        .unwrap();

    for _ in 0..100 {
        if received_by_game.lock().unwrap().len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // 稍等一下，抓住任何错误的额外转发。
    tokio::time::sleep(Duration::from_millis(30)).await;
    let got_game = received_by_game.lock().unwrap().clone();
    assert_eq!(
        got_game,
        vec![b"game-shot-50".to_vec(), b"game-shot-51".to_vec()],
        "late duplicate seq=50 must NOT be delivered twice across NatEntry self-removal + rebuild"
    );

    // QUIC 句柄尚在时也必须能独立释放整张 NAT 表，不能依赖下一轮回收。
    let active = nat.socket_weak_of_flow(dup_flow).unwrap();
    drop(nat);
    tokio::time::timeout(Duration::from_millis(500), async {
        while active.upgrade().is_some() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("NAT worker retained a socket after manager drop");

    game_target_task.abort();
    echo_task.abort();
    client_conn.close(0u32.into(), b"done");
    srv_conn.close(0u32.into(), b"done");
    client_ep.close(0u32.into(), b"done");
    server_ep.close(0u32.into(), b"done");
    let _ = std::fs::remove_file(&data_path);
}

#[tokio::test]
async fn run_server_graceful_shutdown_flushes_state_cleanly() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let data_path =
        std::env::temp_dir().join(format!("ga-graceful-shutdown-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&data_path);

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let opts = ServerOptions {
        listen: "127.0.0.1:0".parse().unwrap(),
        tcp_listen: None,
        tcp_fallback: None,
        panel_listen: "none".to_string(),
        data_file: data_path.clone(),
        token: Some("graceful-test-token".to_string()),
        panel_pass: Some("graceful-test-pass".to_string()),
        public_host: "127.0.0.1".to_string(),
        sni: "localhost".to_string(),
        cert: None,
        key: None,
        dev_domain: "localhost".to_string(),
        masquerade_dir: None,
        brutal_mbps: 0,
    };

    let srv = tokio::spawn(run_server_with_shutdown(opts, shutdown_rx));
    tokio::time::sleep(Duration::from_millis(120)).await;
    let _ = shutdown_tx.send(true);
    let res = tokio::time::timeout(Duration::from_secs(5), srv)
        .await
        .expect("server must exit promptly on shutdown")
        .expect("server task should not panic");
    assert!(res.is_ok(), "graceful shutdown should return Ok: {res:?}");
    assert!(
        data_path.exists(),
        "state file must be persisted on shutdown"
    );
    let _ = std::fs::remove_file(&data_path);
}
