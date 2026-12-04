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

    (client_ep, conn, data_path)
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

    // Mock HTTP fallback backend (simulating local Nginx Hugo blog)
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

    // Pick a free ephemeral TCP port for AnyTLS server
    let probe_sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let anytls_addr = probe_sock.local_addr().unwrap();
    drop(probe_sock);

    let srv_state = state.clone();
    let srv_task = tokio::spawn(async move {
        let _ = anytls::run_anytls_server(AnyTlsServerOptions {
            listen: anytls_addr,
            tls_config: tcp_tls,
            state: srv_state,
            panel_route: None,
            fallback_addr: Some(fb_addr),
            masquerade_dir: None,
        })
        .await;
    });

    // Wait until listener accepts TCP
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

    // 1. Non-AnyTLS HTTP browser request must fall back transparently to mock Nginx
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

    // 2. Authenticated AnyTLS v2 session: settings + padding update + heartbeat + TCP + UoT + kick
    let tcp = TcpStream::connect(anytls_addr).await.unwrap();
    let mut tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();

    let auth = encode_auth_header("anytls-secret-token-42", 30);
    tls.write_all(&auth).await.unwrap();

    // Send cmdSettings with intentionally mismatched padding-md5 to verify cmdUpdatePaddingScheme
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

    // 2a. Heartbeat round-trip
    tls.write_all(&encode_frame(CMD_HEART_REQUEST, 42, &[]).unwrap())
        .await
        .unwrap();
    tls.flush().await.unwrap();
    let (h_hb, _) = read_frame(&mut tls).await.unwrap();
    assert_eq!(h_hb.cmd, CMD_HEART_RESPONSE);
    assert_eq!(h_hb.stream_id, 42);

    // 2b. Server-first TCP banner zero-stall + cmdSYNACK(empty)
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

    // 2c. Failed TCP dial reports error via non-empty cmdSYNACK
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
    // Drain server FIN for stream 2
    let (h_fin, _) = read_frame(&mut tls).await.unwrap();
    assert_eq!(h_fin.cmd, protocol::anytls::CMD_FIN);
    assert_eq!(h_fin.stream_id, 2);

    // 2d. UDP-over-TCP v2 Full Cone UDP echo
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

    // 2e. Admin disable must immediately kick the active AnyTLS TLS session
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
