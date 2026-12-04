use super::*;
use protocol::{ALPN_PROTOCOL, DATAGRAM_RECV_BUFFER};
use quinn::TransportConfig;
use rustls::pki_types::CertificateDer;

#[tokio::test(flavor = "multi_thread")]
async fn shutdown_during_handshake_returns_without_blocking_sender() {
    let stats = Arc::new(ClientStats::default());
    let (tx, rx) = watch::channel(false);
    let opts = ClientOptions {
        primary: UpstreamOptions {
            server: "127.0.0.1:9".to_string(),
            server_name: "localhost".to_string(),
            token: "t".to_string(),
            protocol: NodeProtocol::Gacl,
            game_dup: false,
            insecure: true,
            brutal_mbps: 0,
        },
        secondary: None,
        domestic: DomesticEgress::Direct,
        listen: "127.0.0.1:0".parse().unwrap(),
        enable_tun: false,
        route_mode: RouteModeCell::new(crate::rules::RouteMode::Rule),
        custom_rules: CustomRulesCell::empty(),
        rules_dir: None,
    };
    let client = tokio::spawn(run_client_with_shutdown(opts, stats, None, rx));
    tokio::time::sleep(Duration::from_millis(300)).await;

    // An external shutdown during handshake must unblock the client promptly
    // (regression guard for the stop path: sender never blocks, client exits).
    let sent = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::task::spawn_blocking(move || tx.send(true)),
    )
    .await;
    assert!(
        sent.expect("send(true) blocked").is_ok(),
        "no receiver left"
    );

    let exited = tokio::time::timeout(Duration::from_secs(3), client).await;
    assert!(
        matches!(exited, Ok(Ok(Ok(())))),
        "client did not exit after shutdown: {exited:?}"
    );
}

#[tokio::test]
async fn server_addr_accepts_ip_ipv6_and_domain() {
    validate_server_addr("203.0.113.10:8443").unwrap();
    validate_server_addr("[2001:db8::1]:8443").unwrap();
    validate_server_addr("hk1.example.com:8443").unwrap();
    assert!(validate_server_addr("missing-port.example.com").is_err());
    assert!(validate_server_addr("example.com:0").is_err());

    let resolved = resolve_server_addr("localhost:8443").await.unwrap();
    assert_eq!(resolved.port(), 8443);
    assert!(resolved.ip().is_loopback());
}

#[tokio::test(flavor = "multi_thread")]
async fn hy2_client_end_to_end_auth_tcp_and_udp_loopback() {
    use protocol::hy2::{
        HY2_TCP_STREAM_TYPE, decode_hy2_udp_message, encode_hy2_udp_datagrams, read_varint,
        write_h3_response,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let _ = rustls::crypto::ring::default_provider().install_default();

    // 1. Generate self-signed cert for local QUIC Hysteria2 test server
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
    );
    let mut tls_srv = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    tls_srv.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    let quic_srv = quinn::crypto::rustls::QuicServerConfig::try_from(tls_srv).unwrap();
    let mut srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_srv));
    let mut transport = TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(DATAGRAM_RECV_BUFFER));
    srv_cfg.transport_config(Arc::new(transport));

    let srv_ep = Endpoint::server(srv_cfg, "127.0.0.1:0".parse::<SocketAddr>().unwrap()).unwrap();
    let srv_addr = srv_ep.local_addr().unwrap();

    // Spawn minimal Hysteria2 server handling Auth, 0x401 TCP echo, and UDP echo
    let srv_task = tokio::spawn(async move {
        while let Some(incoming) = srv_ep.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let _ctrl = conn.open_uni().await.ok().map(|mut s| {
                    let bytes = encode_h3_control_stream();
                    tokio::spawn(async move {
                        let _ = s.write_all(&bytes).await;
                        std::future::pending::<()>().await;
                    })
                });
                let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                    return;
                };
                let Ok(headers) = read_h3_headers(&mut recv).await else {
                    return;
                };
                let ok = header_val(&headers, ":method") == Some("POST")
                    && header_val(&headers, ":path") == Some("/auth")
                    && header_val(&headers, "hysteria-auth") == Some("hy2-test-token");
                if !ok {
                    let _ = write_h3_response(&mut send, "404", &[]).await;
                    let _ = send.finish();
                    return;
                }
                let _ = write_h3_response(
                    &mut send,
                    "233",
                    &[("hysteria-udp", "true"), ("hysteria-cc-rx", "auto")],
                )
                .await;
                let _ = send.finish();

                // UDP echo loop
                let udp_conn = conn.clone();
                let udp_task = tokio::spawn(async move {
                    while let Ok(raw) = udp_conn.read_datagram().await {
                        if let Ok(msg) = decode_hy2_udp_message(&raw) {
                            let pkts = encode_hy2_udp_datagrams(
                                msg.session_id,
                                0, // intentionally 0 to verify client doesn't dedup-drop Hy2 replies
                                &msg.addr,
                                msg.data,
                                1150,
                            );
                            for p in pkts {
                                let _ = udp_conn.send_datagram(p);
                            }
                        }
                    }
                });

                // TCP 0x401 echo loop
                while let Ok((mut ts, mut tr)) = conn.accept_bi().await {
                    tokio::spawn(async move {
                        if read_varint(&mut tr).await.ok() != Some(HY2_TCP_STREAM_TYPE) {
                            return;
                        }
                        let Ok(alen) = read_varint(&mut tr).await else {
                            return;
                        };
                        let mut abuf = vec![0u8; alen as usize];
                        if tr.read_exact(&mut abuf).await.is_err() {
                            return;
                        }
                        let Ok(plen) = read_varint(&mut tr).await else {
                            return;
                        };
                        if plen > 0 {
                            let mut pbuf = vec![0u8; plen as usize];
                            if tr.read_exact(&mut pbuf).await.is_err() {
                                return;
                            }
                        }
                        // TCPResponse OK: status=0, msg_len=0, pad_len=0
                        if ts.write_all(&[0x00, 0x00, 0x00]).await.is_err() {
                            return;
                        }
                        let mut buf = [0u8; 1024];
                        while let Ok(Some(n)) = tr.read(&mut buf).await {
                            if n == 0 || ts.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                        let _ = ts.finish();
                    });
                }
                udp_task.abort();
            });
        }
    });

    // 2. Probe valid & invalid tokens over Hysteria2
    let srv_str = srv_addr.to_string();
    probe_node_rtt(
        &srv_str,
        "localhost",
        "hy2-test-token",
        true,
        NodeProtocol::Hysteria2,
    )
    .await
    .expect("valid hy2 probe should succeed");
    let bad_err = probe_node_rtt(
        &srv_str,
        "localhost",
        "wrong-token",
        true,
        NodeProtocol::Hysteria2,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(classify(&bad_err), ConnectError::AuthRejected { .. }),
        "expected auth rejection, got: {bad_err:#}"
    );

    // 3. Start full client in Hysteria2 + Global mode and test SOCKS5 TCP + UDP echo
    let free_port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let (shut_tx, shut_rx) = watch::channel(false);
    let stats = Arc::new(ClientStats::default());
    let opts = ClientOptions {
        primary: UpstreamOptions {
            server: srv_str,
            server_name: "localhost".to_string(),
            token: "hy2-test-token".to_string(),
            protocol: NodeProtocol::Hysteria2,
            game_dup: false,
            insecure: true,
            brutal_mbps: 0,
        },
        secondary: None,
        domestic: DomesticEgress::Direct,
        listen: free_port,
        enable_tun: false,
        route_mode: RouteModeCell::new(crate::rules::RouteMode::Global),
        custom_rules: CustomRulesCell::empty(),
        rules_dir: None,
    };
    let client_stats = stats.clone();
    let client_task = tokio::spawn(run_client_with_shutdown(opts, client_stats, None, shut_rx));

    // Wait until connected & listening
    for _ in 0..40 {
        if stats.connected.load(Ordering::Relaxed)
            && tokio::net::TcpStream::connect(free_port).await.is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(stats.connected.load(Ordering::Relaxed));

    // 3a. SOCKS5 TCP CONNECT -> echo through Hysteria2 0x401 stream
    let mut s5 = tokio::net::TcpStream::connect(free_port).await.unwrap();
    s5.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greet = [0u8; 2];
    s5.read_exact(&mut greet).await.unwrap();
    assert_eq!(greet, [0x05, 0x00]);
    // CONNECT 1.1.1.1:80
    s5.write_all(&[0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0, 80])
        .await
        .unwrap();
    let mut rep = [0u8; 10];
    s5.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0x00);
    s5.write_all(b"hello-hy2-tcp").await.unwrap();
    let mut echo = [0u8; 13];
    s5.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"hello-hy2-tcp");
    drop(s5);

    // 3b. SOCKS5 UDP ASSOCIATE -> send TWO packets (server replies with packet_id=0 for both)
    let mut ctrl = tokio::net::TcpStream::connect(free_port).await.unwrap();
    ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    ctrl.read_exact(&mut greet).await.unwrap();
    ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    ctrl.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0x00);
    let udp_relay = SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(rep[4], rep[5], rep[6], rep[7])),
        u16::from_be_bytes([rep[8], rep[9]]),
    );
    let local_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for msg in [b"hy2-udp-1", b"hy2-udp-2"] {
        let mut pkt = vec![0x00, 0x00, 0x00, 0x01, 8, 8, 8, 8, 0, 53];
        pkt.extend_from_slice(msg);
        local_udp.send_to(&pkt, udp_relay).await.unwrap();
        let mut rbuf = [0u8; 256];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), local_udp.recv_from(&mut rbuf))
            .await
            .expect("udp echo timeout")
            .unwrap();
        assert_eq!(&rbuf[10..n], msg);
    }

    let _ = shut_tx.send(true);
    let clean_exit = tokio::time::timeout(Duration::from_secs(3), client_task)
        .await
        .expect("client shutdown timed out")
        .unwrap();
    assert!(
        clean_exit.is_ok(),
        "user-requested shutdown must return Ok(())"
    );
    srv_task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn anytls_client_end_to_end_probe_socks5_tcp_and_udp_loopback() {
    use protocol::anytls::{
        CMD_FIN, CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_PSH, CMD_SERVER_SETTINGS, CMD_SETTINGS,
        CMD_SYN, CMD_SYNACK, CMD_WASTE, UotRequest, encode_frame, encode_string_map,
        encode_uot_packet, is_uot_v2_target, password_sha256, read_frame, read_uot_packet,
    };
    use protocol::frame::TargetAddr;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsAcceptor;

    let _ = rustls::crypto::ring::default_provider().install_default();

    // 1. Minimal standard AnyTLS v2 loopback server (echoes TCP + UoT v2 UDP, counts TLS sessions)
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
    );
    let tls_srv = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls_srv));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let expected_hash = password_sha256("anytls-client-e2e-pw");
    let accepted_tls = Arc::new(AtomicUsize::new(0));
    let accepted_bg = accepted_tls.clone();
    let uot_fins = Arc::new(AtomicUsize::new(0));
    let uot_fins_bg = uot_fins.clone();

    let srv_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let accepted_bg = accepted_bg.clone();
            let uot_fins_bg = uot_fins_bg.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut auth = [0u8; 34];
                if tls.read_exact(&mut auth).await.is_err() {
                    return;
                }
                if auth[..32] != expected_hash {
                    // Simulate HTTP fallback / rejection on bad password. Drain pipelined client
                    // frames briefly after `shutdown()` so Windows Winsock does not emit a TCP RST
                    // (`WSAECONNABORTED` 10053) due to unread bytes in `SO_RCVBUF`.
                    let _ = tls
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    let _ = tls.shutdown().await;
                    let mut sink = [0u8; 512];
                    while matches!(
                        tokio::time::timeout(Duration::from_millis(100), tls.read(&mut sink)).await,
                        Ok(Ok(n)) if n > 0
                    ) {}
                    return;
                }
                let pad0 = u16::from_be_bytes([auth[32], auth[33]]) as usize;
                if pad0 > 0 {
                    let mut skip = vec![0u8; pad0];
                    if tls.read_exact(&mut skip).await.is_err() {
                        return;
                    }
                }
                accepted_bg.fetch_add(1, Ordering::Relaxed);

                let (mut r, mut w) = tokio::io::split(tls);
                let (tx, mut rx) = mpsc::channel::<Vec<u8>>(128);
                let writer = tokio::spawn(async move {
                    while let Some(wire) = rx.recv().await {
                        if w.write_all(&wire).await.is_err() || w.flush().await.is_err() {
                            break;
                        }
                    }
                });

                let streams: Arc<DashMap<u32, mpsc::Sender<bytes::Bytes>>> =
                    Arc::new(DashMap::new());
                while let Ok((hdr, payload)) = read_frame(&mut r).await {
                    match hdr.cmd {
                        CMD_SETTINGS => {
                            let srv_s = encode_string_map(&[("v", "2")]);
                            let _ = tx
                                .send(encode_frame(CMD_SERVER_SETTINGS, 0, &srv_s).unwrap())
                                .await;
                        }
                        CMD_HEART_REQUEST => {
                            let _ = tx
                                .send(encode_frame(CMD_HEART_RESPONSE, hdr.stream_id, &[]).unwrap())
                                .await;
                        }
                        CMD_SYN => {
                            let sid = hdr.stream_id;
                            let (stx, mut srx) = mpsc::channel::<bytes::Bytes>(64);
                            streams.insert(sid, stx);
                            let tx_s = tx.clone();
                            let streams_s = streams.clone();
                            tokio::spawn(async move {
                                // Accumulate bytes in a simple duplex pipe to reuse async readers
                                let (mut pipe_w, mut pipe_r) = tokio::io::duplex(16 * 1024);
                                let pump = tokio::spawn(async move {
                                    while let Some(chunk) = srx.recv().await {
                                        if pipe_w.write_all(&chunk).await.is_err() {
                                            break;
                                        }
                                    }
                                });
                                let Ok(dst) = TargetAddr::read_socks_addr(&mut pipe_r).await else {
                                    pump.abort();
                                    return;
                                };
                                let _ =
                                    tx_s.send(encode_frame(CMD_SYNACK, sid, &[]).unwrap()).await;
                                if is_uot_v2_target(&dst) {
                                    if let Ok(req) = UotRequest::read_from(&mut pipe_r).await {
                                        while let Ok((paddr, pdata)) = read_uot_packet(
                                            &mut pipe_r,
                                            req.is_connect,
                                            &req.destination,
                                        )
                                        .await
                                        {
                                            let reply =
                                                encode_uot_packet(req.is_connect, &paddr, &pdata)
                                                    .unwrap();
                                            if tx_s
                                                .send(encode_frame(CMD_PSH, sid, &reply).unwrap())
                                                .await
                                                .is_err()
                                            {
                                                break;
                                            }
                                        }
                                    }
                                } else {
                                    let mut buf = [0u8; 1024];
                                    while let Ok(n) = pipe_r.read(&mut buf).await {
                                        if n == 0 {
                                            break;
                                        }
                                        if tx_s
                                            .send(encode_frame(CMD_PSH, sid, &buf[..n]).unwrap())
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                }
                                pump.abort();
                                if streams_s.remove(&sid).is_some() {
                                    let _ =
                                        tx_s.send(encode_frame(CMD_FIN, sid, &[]).unwrap()).await;
                                }
                            });
                        }
                        CMD_PSH => {
                            if let Some(stx) = streams.get(&hdr.stream_id).map(|e| e.clone()) {
                                let _ = stx.send(payload).await;
                            }
                        }
                        CMD_FIN => {
                            if streams.remove(&hdr.stream_id).is_some() {
                                uot_fins_bg.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        CMD_WASTE => {}
                        _ => {}
                    }
                }
                streams.clear();
                writer.abort();
            });
        }
    });

    // 2. Probe valid & invalid tokens over AnyTLS
    let srv_str = srv_addr.to_string();
    probe_node_rtt(
        &srv_str,
        "localhost",
        "anytls-client-e2e-pw",
        true,
        NodeProtocol::AnyTls,
    )
    .await
    .expect("valid anytls probe should succeed");
    let bad_err = probe_node_rtt(
        &srv_str,
        "localhost",
        "wrong-pw",
        true,
        NodeProtocol::AnyTls,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(classify(&bad_err), ConnectError::AuthRejected { .. }),
        "expected auth rejection, got: {bad_err:#}"
    );

    // Reset session count before starting full client
    accepted_tls.store(0, Ordering::Relaxed);

    // 3. Start full client in AnyTLS + Global mode
    let free_port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let (shut_tx, shut_rx) = watch::channel(false);
    let stats = Arc::new(ClientStats::default());
    let opts = ClientOptions {
        primary: UpstreamOptions {
            server: srv_str,
            server_name: "localhost".to_string(),
            token: "anytls-client-e2e-pw".to_string(),
            protocol: NodeProtocol::AnyTls,
            game_dup: false,
            insecure: true,
            brutal_mbps: 0,
        },
        secondary: None,
        domestic: DomesticEgress::Direct,
        listen: free_port,
        enable_tun: false,
        route_mode: RouteModeCell::new(crate::rules::RouteMode::Global),
        custom_rules: CustomRulesCell::empty(),
        rules_dir: None,
    };
    let client_stats = stats.clone();
    let client_task = tokio::spawn(run_client_with_shutdown(opts, client_stats, None, shut_rx));

    for _ in 0..40 {
        if stats.connected.load(Ordering::Relaxed)
            && tokio::net::TcpStream::connect(free_port).await.is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(stats.connected.load(Ordering::Relaxed));

    // 3a. Two sequential SOCKS5 TCP CONNECT echo calls verify both relay AND session reuse!
    for msg in [b"hello-anytls-1", b"hello-anytls-2"] {
        let mut s5 = tokio::net::TcpStream::connect(free_port).await.unwrap();
        s5.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut greet = [0u8; 2];
        s5.read_exact(&mut greet).await.unwrap();
        assert_eq!(greet, [0x05, 0x00]);
        s5.write_all(&[0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0, 80])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        s5.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);
        s5.write_all(msg).await.unwrap();
        let mut echo = vec![0u8; msg.len()];
        s5.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, msg);
        drop(s5);
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    // Control session (1) + at most 1 pooled data session reused across both sequential calls
    assert!(
        accepted_tls.load(Ordering::Relaxed) <= 3,
        "expected pooled TLS reuse, accepted={}",
        accepted_tls.load(Ordering::Relaxed)
    );

    // 3b. Five concurrent SOCKS5 UDP ASSOCIATE sessions -> all multiplex over ONE shared
    // UoT TLS session (zero per-flow TCP+TLS handshake bursts) and emit `cmdFIN` on close.
    let tls_before_udp = accepted_tls.load(Ordering::Relaxed);
    let fins_before_udp = uot_fins.load(Ordering::Relaxed);
    let mut udp_ctrls = Vec::new();
    for idx in 0..5usize {
        let mut ctrl = tokio::net::TcpStream::connect(free_port).await.unwrap();
        ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut greet = [0u8; 2];
        ctrl.read_exact(&mut greet).await.unwrap();
        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        ctrl.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);
        let udp_relay = SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(rep[4], rep[5], rep[6], rep[7])),
            u16::from_be_bytes([rep[8], rep[9]]),
        );
        let local_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let msg = format!("anytls-udp-{idx}");
        let mut pkt = vec![0x00, 0x00, 0x00, 0x01, 8, 8, 8, 8, 0, 53];
        pkt.extend_from_slice(msg.as_bytes());
        local_udp.send_to(&pkt, udp_relay).await.unwrap();
        let mut rbuf = [0u8; 256];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), local_udp.recv_from(&mut rbuf))
            .await
            .expect("AnyTLS UoT udp echo timeout")
            .unwrap();
        assert_eq!(&rbuf[10..n], msg.as_bytes());
        udp_ctrls.push((ctrl, local_udp));
    }
    assert!(
        accepted_tls.load(Ordering::Relaxed) <= tls_before_udp + 1,
        "expected all 5 concurrent UoT flows to share 1 TLS session, before={tls_before_udp} after={}",
        accepted_tls.load(Ordering::Relaxed)
    );
    // Drop all 5 UDP controls -> `release_udp_flow` MUST close `rx` and emit 5 `cmdFIN`s!
    drop(udp_ctrls);
    for _ in 0..40 {
        if uot_fins.load(Ordering::Relaxed) >= fins_before_udp + 5 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        uot_fins.load(Ordering::Relaxed) >= fins_before_udp + 5,
        "expected release_udp_flow to terminate all 5 UoT streams (no tx_ref leak), fins={}",
        uot_fins.load(Ordering::Relaxed) - fins_before_udp
    );

    let _ = shut_tx.send(true);
    let clean_exit = tokio::time::timeout(Duration::from_secs(3), client_task)
        .await
        .expect("client shutdown timed out")
        .unwrap();
    assert!(
        clean_exit.is_ok(),
        "user-requested shutdown must return Ok(())"
    );
    srv_task.abort();
}

/// Regression: when TUN is off and the primary tunnel disconnects BEFORE `netwatch` confirms a
/// route change (while the caller's shutdown channel is still `false`), `run_client_with_shutdown`
/// must return `Err(ConnectError::TunnelLost)` rather than `Ok(())` so the CLI enters reconnect
/// recovery instead of exiting cleanly.
#[tokio::test(flavor = "multi_thread")]
async fn primary_tunnel_drop_without_user_shutdown_returns_tunnel_lost() {
    use protocol::anytls::{
        CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_SERVER_SETTINGS, CMD_SETTINGS, encode_frame,
        encode_string_map, read_frame,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsAcceptor;

    let _ = rustls::crypto::ring::default_provider().install_default();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
    );
    let tls_srv = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls_srv));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let (drop_srv_tx, drop_srv_rx) = watch::channel(false);

    let srv_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let mut drop_rx = drop_srv_rx.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut auth = [0u8; 34];
                if tls.read_exact(&mut auth).await.is_err() {
                    return;
                }
                let pad0 = u16::from_be_bytes([auth[32], auth[33]]) as usize;
                let mut skip = vec![0u8; pad0];
                if tls.read_exact(&mut skip).await.is_err() {
                    return;
                }
                loop {
                    tokio::select! {
                        _ = drop_rx.changed() => {
                            if *drop_rx.borrow() {
                                break;
                            }
                        }
                        f = read_frame(&mut tls) => match f {
                            Ok((hdr, _)) if hdr.cmd == CMD_SETTINGS => {
                                let srv_s = encode_string_map(&[("v", "2")]);
                                let _ = tls
                                    .write_all(&encode_frame(CMD_SERVER_SETTINGS, 0, &srv_s).unwrap())
                                    .await;
                                let _ = tls.flush().await;
                            }
                            Ok((hdr, _)) if hdr.cmd == CMD_HEART_REQUEST => {
                                let _ = tls
                                    .write_all(&encode_frame(CMD_HEART_RESPONSE, hdr.stream_id, &[]).unwrap())
                                    .await;
                                let _ = tls.flush().await;
                            }
                            Ok(_) => {}
                            Err(_) => break,
                        }
                    }
                }
            });
        }
    });

    let free_port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let (_user_shut_tx, user_shut_rx) = watch::channel(false);
    let stats = Arc::new(ClientStats::default());
    let opts = ClientOptions {
        primary: UpstreamOptions {
            server: srv_addr.to_string(),
            server_name: "localhost".to_string(),
            token: "pw".to_string(),
            protocol: NodeProtocol::AnyTls,
            game_dup: false,
            insecure: true,
            brutal_mbps: 0,
        },
        secondary: None,
        domestic: DomesticEgress::Direct,
        listen: free_port,
        enable_tun: false,
        route_mode: RouteModeCell::new(crate::rules::RouteMode::Rule),
        custom_rules: CustomRulesCell::empty(),
        rules_dir: None,
    };

    let client_task = tokio::spawn(run_client_with_shutdown(
        opts,
        stats.clone(),
        None,
        user_shut_rx,
    ));
    for _ in 0..40 {
        if stats.connected.load(Ordering::Relaxed)
            && tokio::net::TcpStream::connect(free_port).await.is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(stats.connected.load(Ordering::Relaxed));

    // Drop the server-side tunnel immediately (well before netwatch's 2x2s window) while
    // keeping `_user_shut_tx` alive and `false`.
    let _ = drop_srv_tx.send(true);
    let outcome = tokio::time::timeout(Duration::from_secs(3), client_task)
        .await
        .expect("client must exit promptly when primary tunnel drops")
        .unwrap();
    let err = outcome.expect_err("involuntary primary drop must not return Ok(())");
    assert!(
        classify(&err).is_tunnel_lost(),
        "expected TunnelLost, got: {:?}",
        classify(&err)
    );
    srv_task.abort();
}

#[test]
fn resolve_session_exit_preserves_tunnel_lost_when_tun_is_enabled() {
    let fp: Option<std::net::IpAddr> = Some("192.168.1.10".parse().unwrap());

    // 1. TUN UDP tx loop detected primary tunnel closure first (`tun_err = TunnelLost`).
    let tun_lost = tun_mode::classify_udp_tx_exit(Ok(true));
    let out1 = resolve_session_exit(false, Ok(()), Some(tun_lost), None, None, fp, fp);
    assert!(classify(&out1.unwrap_err()).is_tunnel_lost());

    // 2. Primary watchdog fired AND TUN simultaneously reported a plain task-exit error:
    //    `tunnel_lost` wins over the secondary TUN error so CLI still enters reconnect recovery.
    let plain_tun = anyhow::anyhow!("TUN 读包任务异常退出");
    let out2 = resolve_session_exit(
        false,
        Ok(()),
        Some(plain_tun),
        None,
        Some("主隧道已断开".into()),
        fp,
        fp,
    );
    assert!(classify(&out2.unwrap_err()).is_tunnel_lost());

    // 3. Genuine TUN failure while primary tunnel stayed up preserves the TUN error as `Other`.
    let out3 = resolve_session_exit(
        false,
        Ok(()),
        Some(anyhow::anyhow!("创建 Wintun 虚拟网卡失败")),
        None,
        None,
        fp,
        fp,
    );
    let c3 = classify(&out3.unwrap_err());
    assert!(!c3.is_tunnel_lost() && c3.is_retryable());
}
