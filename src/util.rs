//! Small self-contained utilities.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

/// Generate a ULID (48-bit ms timestamp + 80 random bits, Crockford base32,
/// 26 chars, most-significant-first per the ULID spec) — the immutable `sub`
/// format (§4.6). Hand-rolled (small, no dependency) and covered by tests.
pub fn new_ulid() -> String {
    const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut random = [0u8; 10]; // 80 random bits
                                // System randomness is a hard dependency of identity issuance; failing
                                // open (e.g. falling back to a timestamp) would be worse than aborting.
    #[allow(clippy::expect_used)]
    getrandom::fill(&mut random).expect("system randomness unavailable");
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
        & ((1 << 48) - 1); // lowest 48 bits of the ms clock

    // 128-bit value, big-endian layout: 48-bit time || 80-bit randomness.
    let mut bytes = [0u8; 16];
    bytes[6..16].copy_from_slice(&random);
    let value = ((now_ms as u128) << 80) | u128::from_be_bytes(bytes);

    // MSB-first Crockford base32: char 0 carries the top 3 bits (0–7),
    // chars 1..26 carry 5 bits each — 3 + 25*5 = 128.
    let mut out = [0u8; 26];
    for (i, slot) in out.iter_mut().enumerate() {
        let shift = 125 - 5 * i;
        *slot = CROCKFORD[((value >> shift) & 0x1f) as usize];
    }
    out.iter().map(|&b| b as char).collect()
}

/// URL-safe base64 without padding.
pub fn b64url_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

pub fn b64url_decode(data: &str) -> Result<Vec<u8>, base64::DecodeError> {
    URL_SAFE_NO_PAD.decode(data)
}

/// Cryptographic randomness (codes, state, key material).
pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    // System randomness is a hard dependency of identity issuance.
    #[allow(clippy::expect_used)]
    getrandom::fill(&mut buf).expect("system randomness unavailable");
    buf
}

/// Lowercase hex encoding (hashes in the audit log and code store).
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub mod time;

/// Percent-encode a query-string component (RFC 3986 unreserved kept:
/// A-Z a-z 0-9 - _ . ~). The one canonical encoder for embedding a value in
/// a query string — duplicates of this have bitten three files already.
pub fn percent_encode_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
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

    /// Decode a ULID string back to its 128-bit value (Crockford base32,
    /// MSB-first) — the spec decoding any external parser would apply.
    fn decode_ulid(u: &str) -> u128 {
        const CROCKFORD: &str = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        assert_eq!(u.len(), 26);
        u.chars().fold(0u128, |acc, c| {
            let v = CROCKFORD
                .find(c.to_ascii_uppercase())
                .unwrap_or_else(|| panic!("non-Crockford char {c}"));
            (acc << 5) | v as u128
        })
    }

    #[test]
    fn ulid_decodes_timestamp_msb_first() {
        let before = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let u = new_ulid();
        let after = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        let value = decode_ulid(&u);
        // First char carries 3 bits (0–7) per the ULID spec.
        let first = u.chars().next().unwrap();
        const CROCKFORD: &str = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        let first_val = CROCKFORD.find(first).unwrap();
        assert!(first_val <= 7, "first char {first} exceeds 3 bits");

        // Top 48 bits of the decoded value are the ms timestamp.
        let decoded_ts = (value >> 80) as u64;
        assert!(
            (before..=after).contains(&decoded_ts),
            "decoded ts {decoded_ts} outside [{before}, {after}]"
        );
    }

    #[test]
    fn ulids_sort_lexicographically_by_time() {
        let first = new_ulid();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let second = new_ulid();
        assert!(
            second > first,
            "later ULID must sort after the earlier one: {first} vs {second}"
        );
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
