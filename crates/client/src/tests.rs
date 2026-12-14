use super::*;
use protocol::{ALPN_PROTOCOL, DATAGRAM_RECV_BUFFER};
use quinn::TransportConfig;
use rustls::pki_types::CertificateDer;

/// `run_client_with_shutdown` 内部会持有进程级 `local_session_lock()`（生产中用于串行化
/// TUN / macOS 网络接管 / 同端口监听的切换）。测试里并发调用它的 4 个用例如果在同一进程内
/// 同时启动，后进来的用例会卡在全局锁上导致各自的 2 秒连接等待超时；用此异步测试锁显式串行化
/// 这 4 个端到端会话用例，同时保持其余 70+ 单测完全并行。
async fn serial_client_session_test_guard() -> tokio::sync::MutexGuard<'static, ()> {
    static GUARD: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    GUARD
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await
}

async fn wait_for_client_ready(stats: &ClientStats, listen: SocketAddr) {
    for _ in 0..100 {
        if stats.connected.load(Ordering::Relaxed)
            && tokio::net::TcpStream::connect(listen).await.is_ok()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        stats.connected.load(Ordering::Relaxed),
        "client did not become ready within 5s on {listen}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn shutdown_during_handshake_returns_without_blocking_sender() {
    let _serial = serial_client_session_test_guard().await;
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

    // 握手期间外部要求关闭，必须立刻放开客户端
    // （停止路径的回归守卫：发送端从不阻塞，客户端会退出）。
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
    let _serial = serial_client_session_test_guard().await;
    use protocol::hy2::{
        HY2_TCP_STREAM_TYPE, decode_hy2_udp_message, encode_hy2_udp_datagrams, read_varint,
        write_h3_response,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let _ = rustls::crypto::ring::default_provider().install_default();

    // 1. 给本地 QUIC Hysteria2 测试服务端生成自签证书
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

    // 拉起最小的 Hysteria2 服务端，处理认证、0x401 TCP 回显和 UDP 回显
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

                // UDP 回显循环
                let udp_conn = conn.clone();
                let udp_task = tokio::spawn(async move {
                    while let Ok(raw) = udp_conn.read_datagram().await {
                        if let Ok(msg) = decode_hy2_udp_message(&raw) {
                            let pkts = encode_hy2_udp_datagrams(
                                msg.session_id,
                                0, // 故意为 0，用来确认客户端不会把 Hy2 应答当成重复丢掉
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

                // TCP 0x401 回显循环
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
                        // TCPResponse 成功：status 为 0，msg_len 为 0，pad_len 为 0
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

    // 2. 在 Hysteria2 上探测合法和非法令牌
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

    // 3. 以 Hysteria2 加全局模式启动完整客户端，并测试 SOCKS5 的 TCP 和 UDP 回显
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

    // 等到已连接并且在监听
    wait_for_client_ready(&stats, free_port).await;

    // 3a. SOCKS5 TCP CONNECT，经 Hysteria2 的 0x401 流回显
    let mut s5 = tokio::net::TcpStream::connect(free_port).await.unwrap();
    s5.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greet = [0u8; 2];
    s5.read_exact(&mut greet).await.unwrap();
    assert_eq!(greet, [0x05, 0x00]);
    // 连接 1.1.1.1 的 80 端口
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

    // 3b. SOCKS5 UDP ASSOCIATE，发两个包（服务端对两个包都用 packet_id 为 0 回复）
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
        let mut rbuf = vec![0u8; 65535];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), local_udp.recv_from(&mut rbuf))
            .await
            .expect("udp echo timeout")
            .unwrap();
        assert_eq!(&rbuf[10..n], msg);
    }

    // 同一 ASSOCIATE 在 IPv4、IPv6、域名间交替，直接验证真实本机 UDP 回包。
    use protocol::frame::TargetAddr;
    for addr in ["127.0.0.1:0", "[::1]:0", "127.0.0.1:0"] {
        let backend = tokio::net::UdpSocket::bind(addr).await.unwrap();
        let actual = backend.local_addr().unwrap();
        let target = if actual.is_ipv6() {
            TargetAddr::Ip(actual)
        } else {
            TargetAddr::Domain(actual.ip().to_string(), actual.port())
        };
        let mut pkt = bytes::BytesMut::from(&[0u8; 3][..]);
        target.encode_into(&mut pkt).unwrap();
        pkt.extend_from_slice(b"direct");
        local_udp.send_to(&pkt, udp_relay).await.unwrap();
        let mut buf = [0; 64];
        let (n, src) = tokio::time::timeout(Duration::from_secs(2), backend.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"direct");
        backend.send_to(b"ok", src).await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), local_udp.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(buf[..n].ends_with(b"ok"));
        assert_eq!(buf[3], if actual.is_ipv6() { 4 } else { 1 });
    }
    assert_eq!(stats.udp_accepted.load(Ordering::Relaxed), 2);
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
    let _serial = serial_client_session_test_guard().await;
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

    // 1. 最小的标准 AnyTLS v2 回环服务端（回显 TCP 和 UoT v2 UDP，并统计 TLS 会话）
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
                    // 密码不对时模拟 HTTP 回退或拒绝。`shutdown()` 之后短暂排掉已排好的客户端
                    // 帧，这样 Windows Winsock 不会因为 `SO_RCVBUF` 里还有没读的字节而发出 TCP RST
                    // 错误码是 `WSAECONNABORTED`（10053）。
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
                                // 把字节积在一条简单的双工管道里，以便复用异步读取器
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

    // 2. 在 AnyTLS 上探测合法和非法令牌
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

    // 启动完整客户端之前先把会话计数清零
    accepted_tls.store(0, Ordering::Relaxed);

    // 3. 以 AnyTLS 加全局模式启动完整客户端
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

    wait_for_client_ready(&stats, free_port).await;

    // 3a. 两次串行的 SOCKS5 TCP CONNECT 回显，同时验证中继和会话复用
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

    // 控制会话（1 条）加最多 1 条池化数据会话，两次串行调用都复用它
    assert!(
        accepted_tls.load(Ordering::Relaxed) <= 3,
        "expected pooled TLS reuse, accepted={}",
        accepted_tls.load(Ordering::Relaxed)
    );

    // 3b. 五个并发的 SOCKS5 UDP ASSOCIATE 会话，全部复用到一条共享的
    // UoT TLS 会话上（每次流零 TCP 加 TLS 握手突发），关闭时发出 `cmdFIN`。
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
        // 超过原 2048 字节本地缓冲，同时保持在 macOS 默认单次 UDP 发送上限以内。
        let msg = if idx == 0 {
            "z".repeat(8192)
        } else {
            format!("anytls-udp-{idx}")
        };
        let mut pkt = vec![0x00, 0x00, 0x00, 0x01, 8, 8, 8, 8, 0, 53];
        pkt.extend_from_slice(msg.as_bytes());
        local_udp.send_to(&pkt, udp_relay).await.unwrap();
        let mut rbuf = vec![0u8; 65535];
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
    // 丢掉全部 5 个 UDP 控制端：`release_udp_flow` 必须关掉 `rx` 并发出 5 个 `cmdFIN`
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

    // 故意保留未完成握手及一个空闲的 UDP ASSOCIATE，主会话退出必须收回这两条连接。
    let mut idle = tokio::net::TcpStream::connect(free_port).await.unwrap();
    idle.write_all(&[5]).await.unwrap();
    let mut ctrl = tokio::net::TcpStream::connect(free_port).await.unwrap();
    ctrl.write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0; 12];
    ctrl.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[..4], [5, 0, 5, 0]);

    let _ = shut_tx.send(true);
    let clean_exit = tokio::time::timeout(Duration::from_secs(3), client_task)
        .await
        .expect("client shutdown timed out")
        .unwrap();
    assert!(
        clean_exit.is_ok(),
        "user-requested shutdown must return Ok(())"
    );
    tokio::time::timeout(Duration::from_secs(1), async {
        for stream in [&mut idle, &mut ctrl] {
            assert!(!matches!(stream.read(&mut [0]).await, Ok(n) if n > 0));
        }
    })
    .await
    .expect("old proxy clients survived session shutdown");
    assert_eq!(stats.active_udp.load(Ordering::Relaxed), 0);
    srv_task.abort();
}

/// 回归：TUN 关掉，而且主隧道在 `netwatch` 确认路由变化之前就断开
/// （调用方的关闭通道仍是 `false`）时，`run_client_with_shutdown`
/// 必须返回 `Err(ConnectError::TunnelLost)`，而不是 `Ok(())`，这样 CLI 会进入重连恢复，而不是干净退出。
#[tokio::test(flavor = "multi_thread")]
async fn primary_tunnel_drop_without_user_shutdown_returns_tunnel_lost() {
    let _serial = serial_client_session_test_guard().await;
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
    wait_for_client_ready(&stats, free_port).await;

    // 立刻丢掉服务端那一侧的隧道（远早于 netwatch 的 2 乘 2 秒窗口），
    // 同时保持 `_user_shut_tx` 活着并且为 `false`。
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

    // 1. TUN 的 UDP 发送循环先发现主隧道关闭（`tun_err = TunnelLost`）。
    let cleanup = ConnectError::NetworkCleanup {
        detail: "test cleanup".into(),
    };
    let error =
        resolve_session_exit(true, Ok(()), Some(cleanup.into()), None, None, fp, fp).unwrap_err();
    assert!(classify(&error).is_network_cleanup());
    let tun_lost = tun_mode::classify_udp_tx_exit(Ok(true));
    let out1 = resolve_session_exit(false, Ok(()), Some(tun_lost), None, None, fp, fp);
    assert!(classify(&out1.unwrap_err()).is_tunnel_lost());

    // 2. 主节点看门狗触发，同时 TUN 报了一个普通的任务退出错误：
    //    `tunnel_lost` 压过次要的 TUN 错误，CLI 仍然进入重连恢复。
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

    // 3. 主隧道还活着时真正的 TUN 失败，保留 TUN 错误为 `Other`。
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

#[tokio::test]
async fn stalled_secondary_cannot_block_primary_and_both_stop_together() {
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (progress_tx, progress_rx) = tokio::sync::oneshot::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let (held, mut released) = tokio::sync::oneshot::channel::<()>();
    let _task = super::spawn_link_monitors(
        async move {
            ready_rx.await.unwrap();
            progress_tx.send(()).unwrap();
            let _ = stop_rx.await;
        },
        async move {
            ready_tx.send(()).unwrap();
            let _held = held;
            std::future::pending::<()>().await;
        },
    );
    tokio::time::timeout(std::time::Duration::from_secs(1), progress_rx)
        .await
        .unwrap()
        .unwrap();
    stop_tx.send(()).unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(1), &mut released)
            .await
            .unwrap()
            .is_err()
    );
}

#[tokio::test]
async fn primary_failure_cancels_secondary_and_slow_secondary_has_a_deadline() {
    let primary = async { anyhow::bail!("failed") };
    let result = tokio::time::timeout(
        Duration::from_secs(1),
        dial_pair::<u32>(primary, std::future::pending(), Duration::from_secs(30)),
    )
    .await;
    assert!(result.unwrap().is_err());
    let (primary, secondary) = tokio::time::timeout(
        Duration::from_secs(1),
        dial_pair(
            async { Ok(Some(7)) },
            std::future::pending(),
            Duration::from_millis(10),
        ),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert_eq!(primary, 7);
    assert!(secondary.is_err());
    let (primary, secondary) = dial_pair(
        async { Ok(Some(1)) },
        async { Ok(Some(2)) },
        Duration::from_secs(1),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!((primary, secondary.unwrap()), (1, Some(2)));
}

#[tokio::test]
async fn tun_readiness_requires_success_and_a_live_session() {
    let stats = ClientStats::default();
    let (shutdown, rx) = watch::channel(false);
    let (tx, ready) = tokio::sync::oneshot::channel();
    let waiting = publish_ready(Some(ready), &stats, &rx);
    tokio::pin!(waiting);
    assert!(
        tokio::time::timeout(Duration::from_millis(10), &mut waiting)
            .await
            .is_err()
    );
    assert!(!stats.connected.load(Ordering::Acquire));
    tx.send(()).unwrap();
    assert!(waiting.await);
    assert!(stats.connected.load(Ordering::Acquire));
    stats.reset();
    let (tx, ready) = tokio::sync::oneshot::channel();
    drop(tx);
    assert!(!publish_ready(Some(ready), &stats, &rx).await);
    shutdown.send(true).unwrap();
    assert!(!publish_ready(None, &stats, &rx).await);
    assert!(!stats.connected.load(Ordering::Acquire));
}

#[test]
fn udp_metrics_count_only_accepted_bytes_and_distinguish_drops() {
    use protocol::pacer::DatagramSendOutcome::*;
    let stats = ClientStats::default();
    for status in [Accepted, Dropped, Oversized, QueueFull] {
        assert!(stats.record_udp_send(status, 55));
    }
    assert!(!stats.record_udp_send(Closed, 55));
    assert_eq!(stats.tx_bytes.load(Ordering::Relaxed), 55);
    for count in [
        &stats.udp_accepted,
        &stats.udp_queue_drops,
        &stats.udp_oversize_drops,
        &stats.udp_send_drops,
    ] {
        assert_eq!(count.load(Ordering::Relaxed), 1);
    }
    stats.reset();
    assert_eq!(stats.udp_accepted.load(Ordering::Relaxed), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn secondary_reconnects_without_restarting_primary() {
    let _serial = serial_client_session_test_guard().await;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
        )
        .unwrap();
    tls.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    let config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
    ));
    let endpoint = Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let server = endpoint.local_addr().unwrap().to_string();
    let (accepted, mut connections) = mpsc::unbounded_channel();
    let backend = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let accepted = accepted.clone();
            tokio::spawn(async move {
                let conn = incoming.await.unwrap();
                let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
                let role = protocol::auth::read_auth_request(&mut rx).await.unwrap();
                tx.write_all(&[AUTH_OK]).await.unwrap();
                tx.finish().unwrap();
                accepted.send((role, conn)).unwrap();
            });
        }
    });
    let node = |role: &str| UpstreamOptions {
        server: server.clone(),
        server_name: "localhost".into(),
        token: role.into(),
        protocol: NodeProtocol::Gacl,
        game_dup: false,
        insecure: true,
        brutal_mbps: 0,
    };
    let listen = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let opts = ClientOptions {
        primary: node("primary"),
        secondary: Some(node("secondary")),
        domestic: DomesticEgress::Secondary,
        listen,
        enable_tun: false,
        route_mode: RouteModeCell::new(crate::rules::RouteMode::Dual),
        custom_rules: CustomRulesCell::empty(),
        rules_dir: None,
    };
    let stats = Arc::new(ClientStats::default());
    let (stop, shutdown) = watch::channel(false);
    let task = tokio::spawn(run_client_with_shutdown(
        opts,
        stats.clone(),
        None,
        shutdown,
    ));
    wait_for_client_ready(&stats, listen).await;
    assert!(stats.secondary_connected.load(Ordering::Acquire));
    let mut primary = Vec::new();
    let mut secondary = Vec::new();
    for _ in 0..4 {
        let (role, conn) = connections.recv().await.unwrap();
        if role == "secondary" {
            secondary.push(conn);
        } else {
            primary.push(conn);
        }
    }
    assert_eq!(primary.len(), 2);
    secondary[0].close(0u32.into(), b"simulate disconnect");
    tokio::time::timeout(Duration::from_secs(6), async {
        while stats.secondary_connected.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        while !stats.secondary_connected.load(Ordering::Acquire) {
            assert!(stats.connected.load(Ordering::Acquire));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        for _ in 0..2 {
            let (role, conn) = connections.recv().await.unwrap();
            assert_eq!(role, "secondary");
            secondary.push(conn);
        }
    })
    .await
    .unwrap();
    assert!(primary.iter().all(|c| c.close_reason().is_none()));
    assert_eq!(stats.secondary_retries.load(Ordering::Relaxed), 1);
    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    backend.abort();
}
