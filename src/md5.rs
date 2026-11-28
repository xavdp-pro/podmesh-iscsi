// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pure Safe-Rust RFC 1321 MD5 & RFC 1994 CHAP-MD5 (`CHAP_A=5`) Authenticator.
//!
//! Used strictly for RFC 3720 / RFC 1994 iSCSI Login CHAP challenge-response
//! interoperability with standard initiators (Linux `open-iscsi`, Microsoft
//! iSCSI Initiator / Hyper-V, VMware ESXi, XCP-ng). All secret comparisons are
//! constant-time.

#![forbid(unsafe_code)]

const S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
    0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
    0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
    0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
    0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
    0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
    0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
    0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
    0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

/// Computes the 16-byte RFC 1321 MD5 digest of `data`.
pub fn md5_digest(data: &[u8]) -> [u8; 16] {
    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            let off = i * 4;
            *word = u32::from_le_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        let mut a = a0;
        let mut b = b0;
        let mut c = c0;
        let mut d = d0;

        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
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

/// Computes RFC 1994 CHAP-MD5 response: `MD5(chap_id || secret || challenge)`.
pub fn chap_md5_response(chap_id: u8, secret: &[u8], challenge: &[u8]) -> [u8; 16] {
    let mut buf = Vec::with_capacity(1 + secret.len() + challenge.len());
    buf.push(chap_id);
    buf.extend_from_slice(secret);
    buf.extend_from_slice(challenge);
    md5_digest(&buf)
}

/// Constant-time slice equality check.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Encodes bytes as `0x` + lowercase hex per RFC 3720 Section 5.1.
pub fn encode_iscsi_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes RFC 3720 `0x...` hexadecimal value (or `0b...` base64 not needed for standard hex CHAP).
pub fn decode_iscsi_binary(val: &str) -> Result<Vec<u8>, String> {
    let s = val.trim();
    if let Some(hex_str) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if hex_str.is_empty() {
            return Err("empty hex value".to_string());
        }
        let normalized = if hex_str.len() % 2 == 1 {
            format!("0{}", hex_str)
        } else {
            hex_str.to_string()
        };
        let mut out = Vec::with_capacity(normalized.len() / 2);
        let bytes = normalized.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let hi = hex_nibble(bytes[i]).ok_or_else(|| format!("invalid hex char '{}'", bytes[i] as char))?;
            let lo = hex_nibble(bytes[i + 1]).ok_or_else(|| format!("invalid hex char '{}'", bytes[i + 1] as char))?;
            out.push((hi << 4) | lo);
            i += 2;
        }
        return Ok(out);
    }
    Err("unsupported iSCSI binary encoding (expected 0x hex)".to_string())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfc1321_md5_vectors() {
        assert_eq!(
            encode_iscsi_hex(&md5_digest(b"")),
            "0xd41d8cd98f00b204e9800998ecf8427e"
        );
        assert_eq!(
            encode_iscsi_hex(&md5_digest(b"abc")),
            "0x900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            encode_iscsi_hex(&md5_digest(b"message digest")),
            "0xf96b697d7cb7938d525a2f31aaf161d0"
        );
        assert_eq!(
            encode_iscsi_hex(&md5_digest(
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
            )),
            "0xd174ab98d277d9f5a5611c2c9f419d9f"
        );
    }

    #[test]
    fn test_chap_md5_roundtrip_and_constant_time() {
        let challenge = decode_iscsi_binary("0x0102030405060708090a0b0c0d0e0f10").unwrap();
        let expected = chap_md5_response(7, b"SuperSovereignSecret2026!", &challenge);
        let wrong = chap_md5_response(7, b"WrongSecret2026!", &challenge);
        assert!(constant_time_eq(&expected, &expected));
        assert!(!constant_time_eq(&expected, &wrong));
    }
}
