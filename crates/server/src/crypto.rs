use rand::RngCore;
use rand::rngs::OsRng;
use ring::{digest, pbkdf2};
use std::num::NonZeroU32;

const TOKEN_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
const PBKDF2_ITERS: u32 = 100_000;
pub(crate) const PBKDF2_PREFIX: &str = "pbkdf2$";

pub fn generate_random_str(len: usize) -> String {
    let mut bytes = vec![0u8; len];
    OsRng.fill_bytes(&mut bytes);
    bytes
        .into_iter()
        .map(|b| TOKEN_ALPHABET[(b as usize) % TOKEN_ALPHABET.len()] as char)
        .collect()
}

/// 常数时间比较 32 字节摘要，不提前返回。
pub(crate) fn constant_time_eq_bytes(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

/// 常数时间的摘要比较：两边都用 SHA-256 哈希，再把全部 32 字节折起来，
/// 不提前返回，这样逐字节的内容差异不会从提前退出泄漏出去。
pub(crate) fn constant_time_eq(a: &str, b: &str) -> bool {
    let da = digest::digest(&digest::SHA256, a.as_bytes());
    let db = digest::digest(&digest::SHA256, b.as_bytes());
    let mut diff = 0u8;
    for (&x, &y) in da.as_ref().iter().zip(db.as_ref().iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

/// 用随机 16 字节盐和 PBKDF2-HMAC-SHA256 哈希面板密码。
/// 格式：`pbkdf2$<迭代次数>$<盐的十六进制>$<派生密钥的十六进制>`。
pub fn hash_password(plain: &str) -> String {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let mut dk = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(PBKDF2_ITERS).expect("non-zero iterations"),
        &salt,
        plain.as_bytes(),
        &mut dk,
    );
    format!(
        "{PBKDF2_PREFIX}{PBKDF2_ITERS}${}${}",
        hex_encode(&salt),
        hex_encode(&dk)
    )
}

/// 用存下来的 PBKDF2 哈希核对候选密码（或旧的明文回退）。
pub fn verify_password(candidate: &str, stored: &str) -> bool {
    if let Some(rest) = stored.strip_prefix(PBKDF2_PREFIX) {
        let mut parts = rest.split('$');
        let Some(iters_str) = parts.next() else {
            return false;
        };
        let Some(salt_hex) = parts.next() else {
            return false;
        };
        let Some(dk_hex) = parts.next() else {
            return false;
        };
        if parts.next().is_some() {
            return false;
        }
        let Ok(iters) = iters_str.parse::<u32>() else {
            return false;
        };
        let Some(iters_nz) = NonZeroU32::new(iters) else {
            return false;
        };
        let (Some(salt), Some(dk)) = (hex_decode(salt_hex), hex_decode(dk_hex)) else {
            return false;
        };
        pbkdf2::verify(
            pbkdf2::PBKDF2_HMAC_SHA256,
            iters_nz,
            &salt,
            candidate.as_bytes(),
            &dk,
        )
        .is_ok()
    } else {
        constant_time_eq(candidate, stored)
    }
}
