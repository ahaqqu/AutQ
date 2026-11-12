//! PKCE (§4.9 item 2): S256 only — `plain` is rejected at the boundary (T1).

use sha2::{Digest, Sha256};

/// Verify an S256 `code_verifier` against the stored `code_challenge`.
/// Verifier grammar: 43–128 chars of `[A-Za-z0-9-._~]` (RFC 7636 §4.1).
pub fn verify_s256(challenge: &str, verifier: &str) -> bool {
    if !valid_verifier(verifier) {
        return false;
    }
    let digest = Sha256::digest(verifier.as_bytes());
    crate::util::b64url_encode(&digest) == challenge
}

/// The challenge we store must itself be an S256 challenge (base64url of a
/// SHA-256 digest = 43 chars).
pub fn is_s256_challenge(challenge: &str) -> bool {
    challenge.len() == 43
        && challenge
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn valid_verifier(verifier: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-._~".contains(c))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn make_challenge(verifier: &str) -> String {
        crate::util::b64url_encode(&Sha256::digest(verifier.as_bytes()))
    }

    #[test]
    fn s256_roundtrip() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = make_challenge(verifier);
        assert!(is_s256_challenge(&challenge));
        assert!(verify_s256(&challenge, verifier));
    }

    #[test]
    fn wrong_verifier_rejected() {
        let challenge = make_challenge("correct-verifier-correct-verifier-correct-verifier-1");
        assert!(!verify_s256(
            &challenge,
            "wrong-verifier-wrong-verifier-wrong-verifier-xxxx"
        ));
    }

    #[test]
    fn bad_lengths_rejected() {
        assert!(!verify_s256("x", "short"));
        let long = "a".repeat(129);
        assert!(!verify_s256("x", &long));
    }

    #[test]
    fn non_s256_challenge_shape_rejected() {
        assert!(!is_s256_challenge("plain-value"));
        assert!(!is_s256_challenge("tooshort"));
    }
}
