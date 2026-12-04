//! Shared AnyTLS v2 wire protocol primitives, dynamic padding scheme, and sing-box
//! UDP-over-TCP (UoT v2) framing.
//!
//! Wire-compatible with `anytls-go` v2 (`docs/protocol.md`), `sing-box` 1.12+, `mihomo`,
//! and `Shadowrocket`.

use crate::frame::TargetAddr;
use anyhow::{Context, Result, bail};
use bytes::{BufMut, Bytes, BytesMut};
use rand::Rng;
use ring::digest::{SHA256, digest};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const PROTOCOL_VERSION: u8 = 2;
pub const FRAME_HEADER_LEN: usize = 7;
/// Maximum payload bytes carried in a single `cmdPSH` frame (kept safely below `u16::MAX`).
pub const MAX_PSH_PAYLOAD: usize = 32 * 1024;

// AnyTLS v1 commands
pub const CMD_WASTE: u8 = 0;
pub const CMD_SYN: u8 = 1;
pub const CMD_PSH: u8 = 2;
pub const CMD_FIN: u8 = 3;
pub const CMD_SETTINGS: u8 = 4;
pub const CMD_ALERT: u8 = 5;
pub const CMD_UPDATE_PADDING_SCHEME: u8 = 6;

// AnyTLS v2 commands
pub const CMD_SYNACK: u8 = 7;
pub const CMD_HEART_REQUEST: u8 = 8;
pub const CMD_HEART_RESPONSE: u8 = 9;
pub const CMD_SERVER_SETTINGS: u8 = 10;

pub const CHECK_MARK: isize = -1;

/// Exact default padding scheme from `anytls-go/proxy/padding/padding.go` (no trailing newline)
/// so its MD5 matches official servers out of the box.
pub const DEFAULT_PADDING_SCHEME: &str = "\
stop=8\n\
0=30-30\n\
1=100-400\n\
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n\
3=9-9,500-1000\n\
4=500-1000\n\
5=500-1000\n\
6=500-1000\n\
7=500-1000";

/// sing-box UDP-over-TCP magic destinations.
pub const UOT_V2_MAGIC_HOST: &str = "sp.v2.udp-over-tcp.arpa";
pub const UOT_V1_MAGIC_HOST: &str = "sp.udp-over-tcp.arpa";

/// sing-box UoT per-packet `AddrParser` address family tags (note: differs from SOCKS5 ATYP!).
pub const UOT_ATYP_IPV4: u8 = 0x00;
pub const UOT_ATYP_IPV6: u8 = 0x01;
pub const UOT_ATYP_DOMAIN: u8 = 0x02;

/// Compute `SHA-256(password)` used as the 32-byte AnyTLS authentication prefix.
pub fn password_sha256(password: &str) -> [u8; 32] {
    let d = digest(&SHA256, password.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Encode the initial AnyTLS authentication packet sent immediately after TLS handshake:
/// `[sha256(password): 32B][padding0_len: u16be][padding0: zero bytes]`
pub fn encode_auth_header(password: &str, padding0_len: u16) -> BytesMut {
    let mut buf = BytesMut::with_capacity(34 + padding0_len as usize);
    buf.put_slice(&password_sha256(password));
    buf.put_u16(padding0_len);
    buf.put_bytes(0, padding0_len as usize);
    buf
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub cmd: u8,
    pub stream_id: u32,
    pub length: u16,
}

impl FrameHeader {
    pub fn encode(&self) -> [u8; FRAME_HEADER_LEN] {
        let mut out = [0u8; FRAME_HEADER_LEN];
        out[0] = self.cmd;
        out[1..5].copy_from_slice(&self.stream_id.to_be_bytes());
        out[5..7].copy_from_slice(&self.length.to_be_bytes());
        out
    }

    pub fn decode(raw: &[u8; FRAME_HEADER_LEN]) -> Self {
        Self {
            cmd: raw[0],
            stream_id: u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]),
            length: u16::from_be_bytes([raw[5], raw[6]]),
        }
    }
}

/// Encode a single AnyTLS frame (`[cmd: 1B][stream_id: 4B][len: 2B][data]`).
pub fn encode_frame(cmd: u8, stream_id: u32, data: &[u8]) -> Result<Vec<u8>> {
    if data.len() > u16::MAX as usize {
        bail!(
            "anytls frame payload exceeds u16::MAX ({} bytes)",
            data.len()
        );
    }
    let hdr = FrameHeader {
        cmd,
        stream_id,
        length: data.len() as u16,
    };
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + data.len());
    out.extend_from_slice(&hdr.encode());
    out.extend_from_slice(data);
    Ok(out)
}

/// Read one AnyTLS frame header and its payload from `reader`.
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<(FrameHeader, Bytes)> {
    let mut raw_hdr = [0u8; FRAME_HEADER_LEN];
    reader.read_exact(&mut raw_hdr).await?;
    let hdr = FrameHeader::decode(&raw_hdr);
    if hdr.length == 0 {
        return Ok((hdr, Bytes::new()));
    }
    let mut payload = vec![0u8; hdr.length as usize];
    reader.read_exact(&mut payload).await?;
    Ok((hdr, Bytes::from(payload)))
}

/// Encode an AnyTLS `StringMap` (`key=value` lines joined by `\n`).
pub fn encode_string_map(entries: &[(&str, &str)]) -> Vec<u8> {
    let mut out = String::new();
    for (i, (k, v)) in entries.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    out.into_bytes()
}

/// Decode an AnyTLS `StringMap` (`key=value` lines separated by `\n`).
pub fn decode_string_map(raw: &[u8]) -> HashMap<String, String> {
    let text = String::from_utf8_lossy(raw);
    let mut map = HashMap::new();
    for line in text.split('\n') {
        let line = line.trim_end_matches('\r');
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    map
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PaddingRule {
    Range(usize, usize),
    CheckMark,
}

/// Parsed AnyTLS `paddingScheme` matching `anytls-go/proxy/padding`.
#[derive(Debug, Clone)]
pub struct PaddingFactory {
    pub raw_scheme: Vec<u8>,
    pub stop: u32,
    pub md5: String,
    rules: HashMap<u32, Vec<PaddingRule>>,
}

impl PaddingFactory {
    pub fn default_scheme() -> Self {
        Self::parse(DEFAULT_PADDING_SCHEME.as_bytes())
            .expect("built-in default padding scheme valid")
    }

    pub fn parse(raw_scheme: &[u8]) -> Option<Self> {
        let map = decode_string_map(raw_scheme);
        if map.is_empty() {
            return None;
        }
        let stop: u32 = map.get("stop")?.trim().parse().ok()?;
        let mut rules = HashMap::new();
        for (k, v) in &map {
            if let Ok(pkt) = k.trim().parse::<u32>() {
                let mut parsed = Vec::new();
                for token in v.split(',') {
                    let token = token.trim();
                    if token == "c" {
                        parsed.push(PaddingRule::CheckMark);
                    } else if let Some((a, b)) = token.split_once('-')
                        && let (Ok(min_v), Ok(max_v)) =
                            (a.trim().parse::<usize>(), b.trim().parse::<usize>())
                    {
                        let (lo, hi) = if min_v <= max_v {
                            (min_v, max_v)
                        } else {
                            (max_v, min_v)
                        };
                        if lo > 0 && hi > 0 {
                            parsed.push(PaddingRule::Range(lo, hi));
                        }
                    }
                }
                if !parsed.is_empty() {
                    rules.insert(pkt, parsed);
                }
            }
        }
        Some(Self {
            raw_scheme: raw_scheme.to_vec(),
            stop,
            md5: md5_hex(raw_scheme),
            rules,
        })
    }

    /// Generate target plaintext TLS record payload sizes for packet index `pkt`.
    /// `CHECK_MARK` (`-1`) instructs the writer to stop padding if all real payload has been flushed.
    pub fn generate_record_payload_sizes(&self, pkt: u32) -> Vec<isize> {
        let Some(entries) = self.rules.get(&pkt) else {
            return Vec::new();
        };
        let mut rng = rand::thread_rng();
        let mut out = Vec::with_capacity(entries.len());
        for rule in entries {
            match *rule {
                PaddingRule::CheckMark => out.push(CHECK_MARK),
                PaddingRule::Range(lo, hi) => {
                    if lo == hi {
                        out.push(lo as isize);
                    } else {
                        out.push(rng.gen_range(lo..hi) as isize);
                    }
                }
            }
        }
        out
    }

    /// Generate `padding0` length for the initial authentication packet.
    pub fn padding0_len(&self) -> u16 {
        self.generate_record_payload_sizes(0)
            .into_iter()
            .find(|&v| v > 0)
            .map(|v| (v as usize).min(u16::MAX as usize) as u16)
            .unwrap_or(0)
    }
}

/// Stateful per-session outbound record shaper implementing `anytls-go`'s `Session.writeConn`.
#[derive(Debug, Default)]
pub struct PaddingShaper {
    send_padding: bool,
    buffering: bool,
    buffer: Vec<u8>,
    pkt_counter: u32,
}

impl PaddingShaper {
    pub fn new(send_padding: bool) -> Self {
        Self {
            send_padding,
            buffering: false,
            buffer: Vec::new(),
            pkt_counter: 0,
        }
    }

    pub fn set_buffering(&mut self, buffering: bool) {
        self.buffering = buffering;
    }

    /// Returns `true` while the shaper is still buffering or applying initial per-packet
    /// padding rules; once `false`, writes pass straight through and may be safely batched.
    pub fn is_shaping(&self) -> bool {
        self.send_padding || self.buffering
    }

    /// Shape outgoing wire bytes into one or more TLS write records according to `factory`.
    pub fn shape_write(&mut self, incoming: &[u8], factory: &PaddingFactory) -> Vec<Vec<u8>> {
        if self.buffering {
            self.buffer.extend_from_slice(incoming);
            return Vec::new();
        }

        let owned;
        let mut b: &[u8] = if !self.buffer.is_empty() {
            let mut combined = std::mem::take(&mut self.buffer);
            combined.extend_from_slice(incoming);
            owned = combined;
            &owned
        } else {
            incoming
        };

        if b.is_empty() {
            return Vec::new();
        }

        if !self.send_padding {
            return vec![b.to_vec()];
        }

        self.pkt_counter = self.pkt_counter.saturating_add(1);
        let pkt = self.pkt_counter;
        if pkt >= factory.stop {
            self.send_padding = false;
            return vec![b.to_vec()];
        }

        let pkt_sizes = factory.generate_record_payload_sizes(pkt);
        if pkt_sizes.is_empty() {
            return vec![b.to_vec()];
        }

        let mut records = Vec::with_capacity(pkt_sizes.len() + 1);
        for target in pkt_sizes {
            let remain = b.len();
            if target == CHECK_MARK {
                if remain == 0 {
                    break;
                } else {
                    continue;
                }
            }
            if target <= 0 {
                continue;
            }
            let target_len = target as usize;
            if remain > target_len {
                records.push(b[..target_len].to_vec());
                b = &b[target_len..];
            } else if remain > 0 {
                let pad_len = target_len
                    .saturating_sub(remain)
                    .saturating_sub(FRAME_HEADER_LEN)
                    .min(u16::MAX as usize);
                let mut rec = Vec::with_capacity(
                    remain
                        + if pad_len > 0 {
                            FRAME_HEADER_LEN + pad_len
                        } else {
                            0
                        },
                );
                rec.extend_from_slice(b);
                if pad_len > 0 {
                    let waste_hdr = FrameHeader {
                        cmd: CMD_WASTE,
                        stream_id: 0,
                        length: pad_len as u16,
                    };
                    rec.extend_from_slice(&waste_hdr.encode());
                    rec.resize(rec.len() + pad_len, 0);
                }
                records.push(rec);
                b = &[];
            } else {
                let pad_len = target_len.min(u16::MAX as usize);
                let mut rec = Vec::with_capacity(FRAME_HEADER_LEN + pad_len);
                let waste_hdr = FrameHeader {
                    cmd: CMD_WASTE,
                    stream_id: 0,
                    length: pad_len as u16,
                };
                rec.extend_from_slice(&waste_hdr.encode());
                rec.resize(FRAME_HEADER_LEN + pad_len, 0);
                records.push(rec);
            }
        }

        if !b.is_empty() {
            records.push(b.to_vec());
        }
        records
    }
}

// ============================================================================
// sing-box UDP-over-TCP (UoT v2 & v1) Wire Codec
// ============================================================================

pub fn is_uot_v2_target(target: &TargetAddr) -> bool {
    matches!(target, TargetAddr::Domain(host, _) if host.eq_ignore_ascii_case(UOT_V2_MAGIC_HOST))
}

pub fn is_uot_v1_target(target: &TargetAddr) -> bool {
    matches!(target, TargetAddr::Domain(host, _) if host.eq_ignore_ascii_case(UOT_V1_MAGIC_HOST))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UotRequest {
    pub is_connect: bool,
    pub destination: TargetAddr,
}

impl UotRequest {
    pub fn encode(&self) -> Result<Bytes> {
        let mut buf = BytesMut::with_capacity(32);
        buf.put_u8(u8::from(self.is_connect));
        self.destination.encode_into(&mut buf)?;
        Ok(buf.freeze())
    }

    pub async fn write_to<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<()> {
        let bytes = self.encode()?;
        writer
            .write_all(&bytes)
            .await
            .context("write UoT v2 request")
    }

    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let is_connect = reader.read_u8().await.context("read UoT isConnect")? != 0;
        let destination = TargetAddr::read_socks_addr(reader)
            .await
            .context("read UoT request destination")?;
        Ok(Self {
            is_connect,
            destination,
        })
    }
}

/// Encode a UoT packet using `sing-box`'s `AddrParser` (`0x00`=IPv4, `0x01`=IPv6, `0x02`=FQDN)
/// when `!is_connect`, or length-prefixed payload only when `is_connect`.
pub fn encode_uot_packet(is_connect: bool, addr: &TargetAddr, payload: &[u8]) -> Result<Bytes> {
    if payload.len() > u16::MAX as usize {
        bail!("UoT payload too large: {} bytes", payload.len());
    }
    let mut buf = BytesMut::with_capacity(32 + payload.len());
    if !is_connect {
        match addr {
            TargetAddr::Ip(SocketAddr::V4(v4)) => {
                buf.put_u8(UOT_ATYP_IPV4);
                buf.put_slice(&v4.ip().octets());
                buf.put_u16(v4.port());
            }
            TargetAddr::Ip(SocketAddr::V6(v6)) => {
                buf.put_u8(UOT_ATYP_IPV6);
                buf.put_slice(&v6.ip().octets());
                buf.put_u16(v6.port());
            }
            TargetAddr::Domain(host, port) => {
                let hb = host.as_bytes();
                if hb.len() > u8::MAX as usize {
                    bail!("UoT domain too long: {host}");
                }
                buf.put_u8(UOT_ATYP_DOMAIN);
                buf.put_u8(hb.len() as u8);
                buf.put_slice(hb);
                buf.put_u16(*port);
            }
        }
    }
    buf.put_u16(payload.len() as u16);
    buf.put_slice(payload);
    Ok(buf.freeze())
}

/// Read one UoT packet from `reader`.
pub async fn read_uot_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
    is_connect: bool,
    fixed_dst: &TargetAddr,
) -> Result<(TargetAddr, Bytes)> {
    let addr = if is_connect {
        fixed_dst.clone()
    } else {
        let atyp = reader.read_u8().await.context("read UoT packet atyp")?;
        match atyp {
            UOT_ATYP_IPV4 => {
                let mut raw = [0u8; 6];
                reader.read_exact(&mut raw).await?;
                let ip = Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]);
                let port = u16::from_be_bytes([raw[4], raw[5]]);
                TargetAddr::Ip(SocketAddr::from((ip, port)))
            }
            UOT_ATYP_IPV6 => {
                let mut raw = [0u8; 18];
                reader.read_exact(&mut raw).await?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&raw[..16]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([raw[16], raw[17]]);
                TargetAddr::Ip(SocketAddr::from((ip, port)))
            }
            UOT_ATYP_DOMAIN => {
                let len = reader.read_u8().await? as usize;
                let mut raw = vec![0u8; len + 2];
                reader.read_exact(&mut raw).await?;
                let host =
                    String::from_utf8(raw[..len].to_vec()).context("invalid UoT utf-8 domain")?;
                let port = u16::from_be_bytes([raw[len], raw[len + 1]]);
                TargetAddr::Domain(host, port)
            }
            other => bail!("unknown UoT packet atyp: {other}"),
        }
    };
    let payload_len = reader.read_u16().await.context("read UoT payload len")? as usize;
    let mut payload = vec![0u8; payload_len];
    reader
        .read_exact(&mut payload)
        .await
        .context("read UoT payload")?;
    Ok((addr, Bytes::from(payload)))
}

// ============================================================================
// Pure-Rust RFC 1321 MD5 (used solely for AnyTLS `padding-md5` negotiation)
// ============================================================================

pub fn md5_digest(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            let o = i * 4;
            *w = u32::from_le_bytes([chunk[o], chunk[o + 1], chunk[o + 2], chunk[o + 3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = tmp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

pub fn md5_hex(input: &[u8]) -> String {
    let digest = md5_digest(input);
    let mut out = String::with_capacity(32);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn md5_rfc1321_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"a"), "0cc175b9c0f1b6a831c399e269772661");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"message digest"),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
        assert_eq!(
            md5_hex(b"abcdefghijklmnopqrstuvwxyz"),
            "c3fcd3d76192e4007dfb496cca67e13b"
        );
    }

    #[test]
    fn default_padding_scheme_parses_and_shapes_packets() {
        let factory = PaddingFactory::default_scheme();
        assert_eq!(factory.stop, 8);
        assert_eq!(factory.padding0_len(), 30);

        let mut shaper = PaddingShaper::new(true);
        shaper.set_buffering(true);
        let settings = encode_frame(
            CMD_SETTINGS,
            0,
            &encode_string_map(&[("v", "2"), ("padding-md5", &factory.md5)]),
        )
        .unwrap();
        assert!(shaper.shape_write(&settings, &factory).is_empty());

        let syn = encode_frame(CMD_SYN, 1, &[]).unwrap();
        assert!(shaper.shape_write(&syn, &factory).is_empty());

        // Release buffer on first stream write -> pkt 1 should coalesce settings+syn+payload
        // and append cmdWaste padding if shorter than 100..400.
        shaper.set_buffering(false);
        let addr_psh = encode_frame(CMD_PSH, 1, b"target").unwrap();
        let records = shaper.shape_write(&addr_psh, &factory);
        assert_eq!(records.len(), 1);
        assert!(records[0].len() >= 100);
        // Re-parsing all frames in records[0] yields SETTINGS, SYN, PSH, and optional WASTE.
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut cur = Cursor::new(&records[0]);
            let (h1, _) = read_frame(&mut cur).await.unwrap();
            assert_eq!(h1.cmd, CMD_SETTINGS);
            let (h2, _) = read_frame(&mut cur).await.unwrap();
            assert_eq!(h2.cmd, CMD_SYN);
            assert_eq!(h2.stream_id, 1);
            let (h3, p3) = read_frame(&mut cur).await.unwrap();
            assert_eq!(h3.cmd, CMD_PSH);
            assert_eq!(p3.as_ref(), b"target");
            if (cur.position() as usize) < records[0].len() {
                let (h4, _) = read_frame(&mut cur).await.unwrap();
                assert_eq!(h4.cmd, CMD_WASTE);
            }
            assert_eq!(cur.position() as usize, records[0].len());
        });

        // pkt 2 uses checkmark `c`: small payload emits 1 record and stops early!
        let small = encode_frame(CMD_PSH, 1, b"hi").unwrap();
        let rec2 = shaper.shape_write(&small, &factory);
        assert_eq!(rec2.len(), 1);
        assert!((400..500).contains(&rec2[0].len()));
        assert!(shaper.is_shaping());

        // Advance through remaining shaping packets until `stop` (8), after which batching is allowed.
        for _ in 3..factory.stop {
            let _ = shaper.shape_write(&small, &factory);
            assert!(shaper.is_shaping());
        }
        let steady = shaper.shape_write(&small, &factory);
        assert!(!shaper.is_shaping());
        assert_eq!(steady, vec![small]);
    }

    #[tokio::test]
    async fn uot_v2_request_and_packet_roundtrip() {
        let req = UotRequest {
            is_connect: false,
            destination: TargetAddr::Ip("0.0.0.0:0".parse().unwrap()),
        };
        let encoded_req = req.encode().unwrap();
        let mut cur = Cursor::new(encoded_req);
        let decoded_req = UotRequest::read_from(&mut cur).await.unwrap();
        assert_eq!(decoded_req, req);

        for target in [
            TargetAddr::Ip("1.1.1.1:53".parse().unwrap()),
            TargetAddr::Ip("[2606:4700:4700::1111]:53".parse().unwrap()),
            TargetAddr::Domain("dns.google".into(), 53),
        ] {
            let pkt = encode_uot_packet(false, &target, b"udp-query").unwrap();
            let mut cur = Cursor::new(pkt);
            let (got_addr, got_payload) = read_uot_packet(&mut cur, false, &req.destination)
                .await
                .unwrap();
            assert_eq!(got_addr, target);
            assert_eq!(got_payload.as_ref(), b"udp-query");
        }

        // Connect mode omits per-packet address
        let fixed = TargetAddr::Ip("8.8.8.8:53".parse().unwrap());
        let pkt = encode_uot_packet(true, &fixed, b"fast").unwrap();
        assert_eq!(pkt.len(), 2 + 4);
        let mut cur = Cursor::new(pkt);
        let (got_addr, got_payload) = read_uot_packet(&mut cur, true, &fixed).await.unwrap();
        assert_eq!(got_addr, fixed);
        assert_eq!(got_payload.as_ref(), b"fast");
    }
}
