//! 一键导出脱敏诊断包（纯 Rust 标准 Store ZIP，零新增第三方依赖）。

use crate::ConnState;
use crate::storage::AppConfig;
use chrono::Local;
use protocol::share::NodeProtocol;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const MAX_LOG_TAIL_BYTES: usize = 256 * 1024;
const REDACTED: &str = "[REDACTED]";

/// 导出诊断包所需的运行态快照（只含展示与排障元数据，不含 UI 上下文）。
pub(crate) struct DiagnosticSnapshot {
    pub(crate) conn_state: ConnState,
    pub(crate) is_admin: bool,
    pub(crate) transport: String,
    pub(crate) quality: Option<protocol::domain::LinkQuality>,
    pub(crate) last_recovery: Option<(u32, std::time::Duration)>,
    pub(crate) last_error: Option<String>,
    pub(crate) recent_ui_logs: Vec<String>,
}

/// 生成诊断包 ZIP 文件，返回最终写入路径。
pub(crate) fn export_diagnostic_zip(
    cfg: &AppConfig,
    snapshot: &DiagnosticSnapshot,
    log_path: &Path,
    out_dir: &Path,
) -> io::Result<PathBuf> {
    fs::create_dir_all(out_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(out_dir, fs::Permissions::from_mode(0o700));
    }

    let known_secrets = collect_known_secrets(cfg);
    let summary = build_summary(cfg, snapshot, &known_secrets);
    let redacted_cfg = redact_config(cfg);
    let cfg_json = serde_json::to_string_pretty(&redacted_cfg)
        .unwrap_or_else(|e| format!("{{\"error\": \"serialize failed: {e}\"}}"));

    let disk_log_raw = read_tail_utf8(log_path, MAX_LOG_TAIL_BYTES);
    let disk_log = redact_log_text(&disk_log_raw, &known_secrets);

    let ui_log_raw = snapshot.recent_ui_logs.join("\n");
    let ui_log = redact_log_text(&ui_log_raw, &known_secrets);

    let zip_bytes = build_store_zip(&[
        ("summary.txt", summary.as_bytes()),
        ("config-redacted.json", cfg_json.as_bytes()),
        ("app-tail.log", disk_log.as_bytes()),
        ("ui-recent.log", ui_log.as_bytes()),
    ]);

    let stamp = Local::now().format("%Y%m%d-%H%M%S");
    let mut target = out_dir.join(format!("game-accel-diag-{stamp}.zip"));
    let mut seq = 1u32;
    while target.exists() {
        target = out_dir.join(format!("game-accel-diag-{stamp}-{seq}.zip"));
        seq += 1;
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&target)?;
    file.write_all(&zip_bytes)?;
    file.sync_all()?;
    Ok(target)
}

fn collect_known_secrets(cfg: &AppConfig) -> Vec<String> {
    let mut out = Vec::new();
    for node in &cfg.nodes {
        let tok = node.token.trim();
        if tok.len() >= 4 && !out.iter().any(|s| s == tok) {
            out.push(tok.to_string());
        }
    }
    // 长密钥优先替换，避免短子串提前截断长令牌
    out.sort_by_key(|s| std::cmp::Reverse(s.len()));
    out
}

fn build_summary(
    cfg: &AppConfig,
    snapshot: &DiagnosticSnapshot,
    known_secrets: &[String],
) -> String {
    let mut gacl_cnt = 0usize;
    let mut hy2_cnt = 0usize;
    let mut anytls_cnt = 0usize;
    for node in &cfg.nodes {
        match node.protocol {
            NodeProtocol::Gacl => gacl_cnt += 1,
            NodeProtocol::Hysteria2 => hy2_cnt += 1,
            NodeProtocol::AnyTls => anytls_cnt += 1,
        }
    }
    let enabled_rules = cfg.custom_rules.iter().filter(|r| r.enabled).count();
    let active_proto = cfg
        .active_node()
        .map(|n| n.protocol.label())
        .unwrap_or("无");
    let last_err = snapshot
        .last_error
        .as_deref()
        .map(|s| redact_log_text(s, known_secrets))
        .unwrap_or_else(|| "无".to_string());

    let quality = snapshot.quality.map_or_else(
        || "无实时样本".into(),
        |sample| {
            let loss = if cfg
                .active_node()
                .is_some_and(|node| !node.protocol.is_tcp())
            {
                format!("{:.2}%", sample.loss_percent())
            } else {
                "不可用".into()
            };
            format!(
                "RTT {} ms，抖动 {:.1} ms，QUIC 丢包率 {loss}",
                sample.rtt_ms,
                sample.jitter_ms()
            )
        },
    );
    let recovery = snapshot.last_recovery.map_or_else(
        || "无".into(),
        |(attempts, elapsed)| format!("{attempts} 次尝试，耗时 {} ms", elapsed.as_millis()),
    );

    format!(
        "GameAccel 诊断摘要\n\
         ==================\n\
         导出时间: {}\n\
         应用版本: v{}\n\
         操作系统: {} ({})\n\
         配置版本: schema v{}\n\
         管理员权限: {}\n\
         连接状态: {:?}\n\
         接管模式: {:?}\n\
         分流模式: {} (国内节点已配置: {})\n\
         本地监听: {}\n\
         系统代理守护: {}\n\
         节点统计: 总计 {}（GACL {}, Hysteria2 {}, AnyTLS {}，当前协议 {}）\n\
         订阅数量: {}\n\
         自定义规则: 已启用 {} / 共 {} 条\n\
         转发统计: {}\n\
         链路质量: {quality}\n\
         最近自动恢复: {recovery}\n\
         最近错误: {}\n",
        Local::now().format("%Y-%m-%d %H:%M:%S %z"),
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
        cfg.schema_version,
        snapshot.is_admin,
        snapshot.conn_state,
        cfg.proxy_mode,
        cfg.route_mode.label(),
        cfg.domestic_node().is_some(),
        cfg.listen_addr,
        cfg.proxy_guard,
        cfg.nodes.len(),
        gacl_cnt,
        hy2_cnt,
        anytls_cnt,
        active_proto,
        cfg.subscriptions.len(),
        enabled_rules,
        cfg.custom_rules.len(),
        snapshot.transport,
        last_err,
    )
}

pub(crate) fn redact_config(cfg: &AppConfig) -> AppConfig {
    let mut out = cfg.clone();
    for node in &mut out.nodes {
        if !node.token.trim().is_empty() {
            node.token = REDACTED.to_string();
        }
        if let Some(src) = node.source.as_mut() {
            *src = redact_url(src);
        }
    }
    for sub in &mut out.subscriptions {
        sub.url = redact_url(&sub.url);
    }
    for srv in &mut out.admin_servers {
        srv.base_url = redact_url(&srv.base_url);
    }
    out
}

/// 保留 URL 的协议与主机端口以便排障，脱敏其中的账号密码、敏感路径段与查询参数。
pub(crate) fn redact_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some(scheme_end) = trimmed.find("://") else {
        return if trimmed.is_empty() {
            String::new()
        } else {
            REDACTED.to_string()
        };
    };
    let scheme = &trimmed[..scheme_end + 3];
    let rest = &trimmed[scheme_end + 3..];
    let split_idx = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, suffix) = rest.split_at(split_idx);
    let host_part = match authority.rsplit_once('@') {
        Some((_, hp)) => format!("{REDACTED}@{hp}"),
        None => authority.to_string(),
    };
    if suffix.is_empty() || suffix == "/" {
        format!("{scheme}{host_part}{suffix}")
    } else {
        format!("{scheme}{host_part}/{REDACTED}")
    }
}

/// 脱敏日志文本中的已知节点令牌及常见凭据字段。
pub(crate) fn redact_log_text(raw: &str, known_secrets: &[String]) -> String {
    let mut text = raw.to_string();
    for secret in known_secrets {
        if !secret.is_empty() {
            text = text.replace(secret, REDACTED);
        }
    }
    text.lines()
        .map(redact_line_credentials)
        .collect::<Vec<_>>()
        .join("\n")
}

fn redact_line_credentials(line: &str) -> String {
    let mut out = line.to_string();
    // 脱敏同一行内可能出现的全部 URL `user:pass@` 凭据（含 gacl:// / hy2:// / http://）
    let mut scan = 0usize;
    while scan < out.len() {
        let Some(rel_scheme) = out[scan..].find("://") else {
            break;
        };
        let after_scheme = scan + rel_scheme + 3;
        if let Some(rel_at) = out[after_scheme..].find('@') {
            let at_idx = after_scheme + rel_at;
            let between = &out[after_scheme..at_idx];
            if !between.contains(['/', ' ', '\t']) {
                out.replace_range(after_scheme..at_idx, REDACTED);
                scan = after_scheme + REDACTED.len() + 1;
                continue;
            }
        }
        scan = after_scheme;
    }
    for key in ["token=", "password=", "pass=", "authorization:", "bearer "] {
        let mut search_from = 0usize;
        while search_from < out.len() {
            let lower = out.to_ascii_lowercase();
            let Some(rel_pos) = lower[search_from..].find(key) else {
                break;
            };
            let mut val_start = search_from + rel_pos + key.len();
            if key == "authorization:" {
                while let Some(b) = out.as_bytes().get(val_start)
                    && matches!(b, b' ' | b'\t')
                {
                    val_start += 1;
                }
                if val_start < out.len() {
                    out.replace_range(val_start..out.len(), REDACTED);
                }
                break;
            }
            let val_end = out[val_start..]
                .find([' ', '\t', '&', '"', '\'', ',', ';', ')', ']'])
                .map(|i| val_start + i)
                .unwrap_or(out.len());
            if val_end > val_start {
                out.replace_range(val_start..val_end, REDACTED);
                search_from = val_start + REDACTED.len();
            } else {
                search_from = val_start;
            }
        }
    }
    out
}

fn read_tail_utf8(path: &Path, max_bytes: usize) -> String {
    let Ok(mut file) = fs::File::open(path) else {
        return "(未找到磁盘日志文件)".to_string();
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let mut truncated = false;
    if len > max_bytes as u64 {
        let _ = file.seek(SeekFrom::Start(len - max_bytes as u64));
        truncated = true;
    }
    let mut buf = Vec::new();
    if file.read_to_end(&mut buf).is_err() {
        return "(读取磁盘日志文件失败)".to_string();
    }
    let body = String::from_utf8_lossy(&buf);
    if truncated {
        // 丢弃截断产生的第一行残片，保证日志行完整
        let aligned = body.find('\n').map(|i| &body[i + 1..]).unwrap_or(&body);
        format!("--- [已截取最近 {} KB] ---\n{aligned}", max_bytes / 1024)
    } else {
        body.into_owned()
    }
}

/// 标准 IEEE 802.3 CRC32（与 ZIP 规范一致）。
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// 构造无压缩（Store / method 0）的标准 PKZIP 2.0 归档字节流。
fn build_store_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();

    for &(name, data) in entries {
        let name_bytes = name.as_bytes();
        let crc = crc32_ieee(data);
        let size = data.len() as u32;
        let local_offset = out.len() as u32;

        // Local File Header (30 bytes + filename)
        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed: 2.0
        out.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 filename flag
        out.extend_from_slice(&0u16.to_le_bytes()); // compression: store (0)
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0x5421u16.to_le_bytes()); // mod date (2022-01-01)
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        // Central Directory Header (46 bytes + filename)
        central.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
        central.extend_from_slice(&0u16.to_le_bytes()); // compression: store
        central.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central.extend_from_slice(&0x5421u16.to_le_bytes()); // mod date
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central.extend_from_slice(&0u16.to_le_bytes()); // disk start
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }

    let central_offset = out.len() as u32;
    let central_size = central.len() as u32;
    let count = entries.len() as u16;
    out.extend_from_slice(&central);

    // End of Central Directory Record (22 bytes)
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{AdminServerProfile, SubscriptionEntry};
    use protocol::share::NodeProfile;

    #[test]
    fn crc32_matches_ieee_standard_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn redact_config_strips_node_tokens_and_subscription_secrets() {
        let cfg = AppConfig {
            nodes: vec![NodeProfile {
                id: "n1".to_string(),
                name: "HK".to_string(),
                server: "1.2.3.4:443".to_string(),
                sni: "hk.example.com".to_string(),
                token: "super-secret-node-token".to_string(),
                protocol: NodeProtocol::AnyTls,
                game_dup: false,
                insecure: false,
                brutal_mbps: 0,
                source: Some("https://sub.example.com/sub/secret-key-999?foo=bar".to_string()),
            }],
            subscriptions: vec![SubscriptionEntry {
                name: "主订阅".to_string(),
                url: "https://user:pw@sub.example.com:8443/sub/abc123?token=xyz".to_string(),
                last_updated: None,
                expire_at: None,
                traffic_used_gb: None,
                traffic_limit_gb: None,
            }],
            admin_servers: vec![AdminServerProfile {
                id: "s1".to_string(),
                name: "面板".to_string(),
                base_url: "https://admin:pass123@panel.example.com/admin?key=1".to_string(),
                via_tunnel: false,
                username: "admin".to_string(),
            }],
            ..AppConfig::default()
        };

        let safe = redact_config(&cfg);
        assert_eq!(safe.nodes[0].token, REDACTED);
        assert_eq!(
            safe.nodes[0].source.as_deref(),
            Some("https://sub.example.com/[REDACTED]")
        );
        assert_eq!(
            safe.subscriptions[0].url,
            "https://[REDACTED]@sub.example.com:8443/[REDACTED]"
        );
        assert_eq!(
            safe.admin_servers[0].base_url,
            "https://[REDACTED]@panel.example.com/[REDACTED]"
        );
    }

    #[test]
    fn redact_log_text_strips_known_tokens_and_auth_headers() {
        let raw = "connecting with my-real-secret-42\nGET https://alice:hunter2@host/api?token=abc123&token=def456&x=1 -> gacl://secondsecret@node:443\nAuthorization: Basic dXNlcjpwYXNz\nAuthorization: Bearer eyJhbGciOi\n";
        let redacted = redact_log_text(raw, &["my-real-secret-42".to_string()]);
        assert!(!redacted.contains("my-real-secret-42"));
        assert!(!redacted.contains("hunter2"));
        assert!(!redacted.contains("secondsecret"));
        assert!(!redacted.contains("abc123"));
        assert!(!redacted.contains("def456"));
        assert!(!redacted.contains("dXNlcjpwYXNz"));
        assert!(!redacted.contains("eyJhbGciOi"));
    }

    #[test]
    fn export_diagnostic_zip_writes_valid_archive_without_leaking_secrets() {
        let dir = std::env::temp_dir().join(format!("ga-diag-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("app.log");
        let secret = "top-secret-token-xyz987";
        fs::write(&log_path, format!("[INFO] dial failed token={secret}\n")).unwrap();

        let cfg = AppConfig {
            nodes: vec![NodeProfile {
                id: "n1".to_string(),
                name: "JP".to_string(),
                server: "2.3.4.5:8443".to_string(),
                sni: "jp.example.com".to_string(),
                token: secret.to_string(),
                protocol: NodeProtocol::Gacl,
                game_dup: true,
                insecure: false,
                brutal_mbps: 0,
                source: None,
            }],
            active_node_id: "n1".to_string(),
            ..AppConfig::default()
        };
        let snap = DiagnosticSnapshot {
            transport: client::relay::ClientStats::default().transport_summary(),
            conn_state: ConnState::Connected,
            quality: Some(protocol::domain::LinkQuality {
                rtt_ms: 45,
                jitter_tenths_ms: 12,
                loss_bps: 120,
                dup_active: true,
            }),
            last_recovery: Some((2, std::time::Duration::from_millis(1350))),
            is_admin: false,
            last_error: Some(format!("auth failed with {secret}")),
            recent_ui_logs: vec![format!("[12:00:00] tried {secret}")],
        };

        let summary = build_summary(&cfg, &snap, &collect_known_secrets(&cfg));
        assert!(summary.contains("隧道 UDP 上行入队 0"));
        assert!(summary.contains("副节点重试 0"));
        let zip_path = export_diagnostic_zip(&cfg, &snap, &log_path, &dir.join("out")).unwrap();
        let bytes = fs::read(&zip_path).unwrap();
        assert_eq!(&bytes[0..4], b"PK\x03\x04");
        assert!(bytes.windows(4).any(|w| w == b"PK\x05\x06"));
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("summary.txt"));
        assert!(text.contains("RTT 45 ms，抖动 1.2 ms，QUIC 丢包率 1.20%"));
        assert!(text.contains("2 次尝试，耗时 1350 ms"));
        assert!(text.contains("config-redacted.json"));
        assert!(text.contains("app-tail.log"));
        assert!(text.contains("ui-recent.log"));
        assert!(
            !text.contains(secret),
            "diagnostic zip must never contain raw node token"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
