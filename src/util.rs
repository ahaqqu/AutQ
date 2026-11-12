//! Small self-contained utilities.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

/// Generate a ULID (48-bit ms timestamp + 80 random bits, Crockford base32,
/// 26 chars) — the immutable `sub` format (§4.6). Hand-rolled (small, no
/// dependency) and covered by tests.
pub fn new_ulid() -> String {
    const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut bytes = [0u8; 16];
    // System randomness is a hard dependency of identity issuance; failing
    // open (e.g. falling back to a timestamp) would be worse than aborting.
    #[allow(clippy::expect_used)]
    getrandom::fill(&mut bytes).expect("system randomness unavailable");
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let mut raw = [0u8; 16]; // big-endian: 48-bit time || 80-bit randomness
    let now_bytes = now_ms.to_be_bytes();
    raw[0..6].copy_from_slice(&now_bytes[2..8]); // lowest 48 bits of the ms clock
    raw[6..16].copy_from_slice(&bytes[0..10]);

    // 128 bits -> 26 * 5 bits (last value truncated to 2 bits, per spec).
    let mut out = [0u8; 26];
    let mut acc: u32 = 0;
    let mut acc_bits = 0usize;
    let mut idx = 26;
    for &byte in raw.iter() {
        acc = (acc << 8) | byte as u32;
        acc_bits += 8;
        while acc_bits >= 5 && idx > 0 {
            acc_bits -= 5;
            idx -= 1;
            out[idx] = CROCKFORD[((acc >> acc_bits) & 0x1f) as usize];
        }
    }
    out[0] = CROCKFORD[(acc & 0x3) as usize]; // remaining 2 bits
    String::from_utf8_lossy(&out).into_owned()
}

/// URL-safe base64 without padding.
pub fn b64url_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

pub fn b64url_decode(data: &str) -> Result<Vec<u8>, base64::DecodeError> {
    URL_SAFE_NO_PAD.decode(data)
}

/// Constant-time-ish equality: compare SHA-256 digests instead of raw bytes so
/// timing leaks nothing about *where* two secrets differ. (For hash-vs-hash
/// comparison this is the standard no-`subtle` pattern.)
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use sha2::{Digest, Sha256};
    let ha = Sha256::digest(a);
    let hb = Sha256::digest(b);
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= ha[i] ^ hb[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn ulid_shape() {
        const ALPHABET: &str = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        for _ in 0..50 {
            let u = new_ulid();
            assert_eq!(u.len(), 26);
            assert!(u.chars().all(|c| ALPHABET.contains(c)), "bad char in {u}");
        }
    }

    #[test]
    fn ulids_are_unique_across_generate() {
        let set: std::collections::HashSet<String> = (0..500).map(|_| new_ulid()).collect();
        assert_eq!(set.len(), 500);
    }

    #[test]
    fn ct_eq_basic() {
        assert!(ct_eq(b"same", b"same"));
        assert!(!ct_eq(b"same", b"diff"));
        assert!(!ct_eq(b"", b"x"));
        assert!(ct_eq(b"", b""));
    }

    #[test]
    fn b64url_roundtrip() {
        let data: Vec<u8> = (0..=255u8).collect();
        assert_eq!(b64url_decode(&b64url_encode(&data)).unwrap(), data);
        assert!(!b64url_encode(&data).contains('+'));
        assert!(!b64url_encode(&data).contains('/'));
        assert!(!b64url_encode(&data).contains('='));
    }
}
