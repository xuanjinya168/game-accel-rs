use crate::relay::{ClientStats, relay_direct};
use crate::rules::{Route, Router};
use crate::tunnel::Tunnels;
use anyhow::{Context, Result, bail};
use protocol::frame::TargetAddr;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const INTERNAL_PANEL_HOST: &str = "panel.gacl.local";

/// 在混合端口上处理 HTTP 和 HTTPS（CONNECT）代理请求，
/// 以及来自本机回环的直访请求（相对路径 `GET /...`，转发至主隧道内管理面板，
/// 让「仅端口」模式下系统浏览器无需配置代理也能直接打开服务端 Web 面板）。
pub(crate) async fn handle_http_proxy_client(
    mut client: TcpStream,
    tunnels: Arc<Tunnels>,
    stats: Arc<ClientStats>,
    router: Arc<Router>,
) -> Result<()> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if buf.len() > 16 * 1024 {
            bail!("http header too large");
        }
        let n = client.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_double_crlf(&buf) {
            break pos;
        }
    };

    let header_str =
        std::str::from_utf8(&buf[..header_end]).context("invalid http header utf-8")?;
    let leftover = &buf[header_end + 4..];
    const BAD_GATEWAY: &[u8] =
        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    const FORBIDDEN: &[u8] =
        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    let is_loopback_peer = client.peer_addr().is_ok_and(|a| a.ip().is_loopback());
    let parsed = match parse_http_request(header_str, leftover, is_loopback_peer)? {
        ParsedRequest::Forbidden => {
            let _ = client.write_all(FORBIDDEN).await;
            return Ok(());
        }
        ParsedRequest::Forward(req) => req,
    };

    let route = if parsed.force_primary {
        Route::Primary
    } else {
        router.decide(&parsed.target).await
    };
    let Some(tunnel) = tunnels.for_route(route) else {
        let fail = if parsed.ok_reply.is_some() {
            Some(BAD_GATEWAY)
        } else {
            parsed.fail_reply
        };
        return relay_direct(
            &router,
            client,
            &parsed.target,
            parsed.ok_reply,
            &parsed.upstream_preamble,
            fail,
        )
        .await;
    };

    let (mut quic_send, quic_recv) = tunnel.open_tcp(&parsed.target).await?;
    if let Some(reply) = parsed.ok_reply {
        client.write_all(reply).await?;
    }
    if !parsed.upstream_preamble.is_empty() {
        quic_send.write_all(&parsed.upstream_preamble).await?;
        stats
            .tx_bytes
            .fetch_add(parsed.upstream_preamble.len() as u64, Ordering::Relaxed);
    }
    tunnel
        .relay_tcp(client, quic_send, quic_recv, stats, parsed.fail_reply)
        .await
}

struct ForwardRequest {
    target: TargetAddr,
    ok_reply: Option<&'static [u8]>,
    upstream_preamble: Vec<u8>,
    fail_reply: Option<&'static [u8]>,
    force_primary: bool,
}

enum ParsedRequest {
    Forbidden,
    Forward(ForwardRequest),
}

fn parse_http_request(
    header_str: &str,
    leftover: &[u8],
    is_loopback_peer: bool,
) -> Result<ParsedRequest> {
    const BAD_GATEWAY: &[u8] =
        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().context("empty http request")?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().context("missing http method")?;
    let raw_target = parts.next().context("missing http target")?;
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method.eq_ignore_ascii_case("CONNECT") {
        return Ok(ParsedRequest::Forward(ForwardRequest {
            target: parse_host_port(raw_target, 443)?,
            ok_reply: Some(&b"HTTP/1.1 200 Connection Established\r\n\r\n"[..]),
            upstream_preamble: leftover.to_vec(),
            fail_reply: None,
            force_primary: false,
        }));
    }

    let (target, path, force_primary) = if raw_target.starts_with('/') {
        if !is_loopback_peer {
            return Ok(ParsedRequest::Forbidden);
        }
        (
            TargetAddr::Domain(INTERNAL_PANEL_HOST.to_string(), 80),
            raw_target.to_string(),
            true,
        )
    } else {
        let (target, path) = parse_http_url(raw_target)?;
        (target, path, false)
    };

    let mut rebuilt = String::with_capacity(header_str.len() + 32);
    rebuilt.push_str(method);
    rebuilt.push(' ');
    rebuilt.push_str(&path);
    rebuilt.push(' ');
    rebuilt.push_str(version);
    rebuilt.push_str("\r\n");
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("proxy-connection:")
            || lower.starts_with("connection:")
            || lower.starts_with("keep-alive:")
        {
            continue;
        }
        rebuilt.push_str(line);
        rebuilt.push_str("\r\n");
    }
    rebuilt.push_str("Connection: close\r\n\r\n");
    let mut preamble = rebuilt.into_bytes();
    preamble.extend_from_slice(leftover);

    Ok(ParsedRequest::Forward(ForwardRequest {
        target,
        ok_reply: None,
        upstream_preamble: preamble,
        fail_reply: Some(BAD_GATEWAY),
        force_primary,
    }))
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_host_port(s: &str, default_port: u16) -> Result<TargetAddr> {
    if let Ok(sock) = s.parse::<SocketAddr>() {
        return Ok(TargetAddr::Ip(sock));
    }
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        if let Some((ip_part, after)) = rest.split_once(']') {
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            (ip_part, port)
        } else {
            bail!("invalid ipv6 host: {s}");
        }
    } else if let Some((h, p)) = s.rsplit_once(':') {
        let port = p.parse::<u16>().context("invalid port")?;
        (h, port)
    } else {
        (s, default_port)
    };

    if let Ok(ip) = host.parse::<IpAddr>() {
        Ok(TargetAddr::Ip(SocketAddr::new(ip, port)))
    } else {
        Ok(TargetAddr::Domain(host.to_string(), port))
    }
}

fn parse_http_url(url: &str) -> Result<(TargetAddr, String)> {
    let without_scheme = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("HTTP://"))
        .unwrap_or(url);
    let (authority, path) = match without_scheme.find('/') {
        Some(idx) => (&without_scheme[..idx], &without_scheme[idx..]),
        None => (without_scheme, "/"),
    };
    let target = parse_host_port(authority, 80)?;
    Ok((target, path.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_form_from_loopback_forwards_to_internal_panel() {
        let header = "POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:1080\r\nCookie: gacl_sid=abc\r\nConnection: keep-alive\r\nContent-Length: 2";
        let ParsedRequest::Forward(req) = parse_http_request(header, b"{}", true).unwrap() else {
            panic!("expected forward request");
        };
        assert!(req.force_primary);
        assert_eq!(
            req.target,
            TargetAddr::Domain("panel.gacl.local".to_string(), 80)
        );
        let text = String::from_utf8(req.upstream_preamble).unwrap();
        assert!(text.starts_with("POST /api/login HTTP/1.1\r\n"));
        assert!(text.contains("Cookie: gacl_sid=abc\r\n"));
        assert!(!text.to_ascii_lowercase().contains("keep-alive"));
        assert!(text.ends_with("Connection: close\r\n\r\n{}"));
    }

    #[test]
    fn origin_form_from_non_loopback_is_forbidden() {
        let header = "GET / HTTP/1.1\r\nHost: 192.168.1.10:1080";
        assert!(matches!(
            parse_http_request(header, b"", false).unwrap(),
            ParsedRequest::Forbidden
        ));
    }

    #[test]
    fn absolute_form_proxy_request_keeps_target_and_path() {
        let header = "GET http://198.18.0.1/api/overview HTTP/1.1\r\nHost: 198.18.0.1";
        let ParsedRequest::Forward(req) = parse_http_request(header, b"", true).unwrap() else {
            panic!("expected forward request");
        };
        assert!(!req.force_primary);
        assert_eq!(req.target, TargetAddr::Ip("198.18.0.1:80".parse().unwrap()));
        let text = String::from_utf8(req.upstream_preamble).unwrap();
        assert!(text.starts_with("GET /api/overview HTTP/1.1\r\n"));
    }
}
