//! Registration-time boundary validation for the admin client registry
//! (repo rule 6: validation at every external boundary — `garde`-shaped
//! checks, Valibot intent re-expressed in Rust).
//!
//! Pure functions over the raw inputs so both the handler and these unit
//! tests exercise exactly the rules that reach the store.

use openidconnect::RedirectUrl;
use serde_json::Value;

/// Every redirect URI must be an absolute http(s) URL with a host (§4.9
/// item 2: the authorize endpoint later exact-matches against these, so a
/// relative or opaque entry would never match — and a malformed one would
/// quietly disable the client).
pub(crate) fn redirect_uris(uris: &[String]) -> Result<(), String> {
    for uri in uris {
        // `RedirectUrl::new` parses via the `url` crate — validation without
        // taking on a new direct dependency.
        let parsed = RedirectUrl::new(uri.clone())
            .map_err(|_| format!("redirect_uri is not an absolute URL: {uri}"))?;
        let url = parsed.url();
        if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
            return Err(format!(
                "redirect_uri must be an absolute http(s) URL with a host: {uri}"
            ));
        }
    }
    Ok(())
}

/// A public JWK (A6, D14): must parse as a JWK, be an RSA or EC *public*
/// key (no symmetric keys, no OKP), and declare its `alg`.
pub(crate) fn public_jwk(jwk: &Value) -> Result<(), String> {
    use jsonwebtoken::jwk::{AlgorithmParameters, Jwk};

    // jsonwebtoken ignores unknown members when deserializing, so the
    // private-material check must look at the raw value: a `d` member on a
    // registration request is a leaked private key, never accepted.
    if jwk.get("d").is_some() {
        return Err("public_jwk must not carry the private \"d\" member".to_owned());
    }
    let parsed: Jwk = serde_json::from_value(jwk.clone())
        .map_err(|_| "public_jwk is not a parseable JWK".to_owned())?;
    match parsed.algorithm {
        AlgorithmParameters::RSA(_) | AlgorithmParameters::EllipticCurve(_) => {}
        _ => return Err("public_jwk must be an RSA or EC public key".to_owned()),
    }
    if parsed.common.key_algorithm.is_none() {
        return Err("public_jwk must declare an alg".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rsa_jwk(extra: Value) -> Value {
        let mut jwk = json!({
            "kty": "RSA",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT6yzGxN0bWyCzQh_UiLe-1Z3Ug",
            "e": "AQAB",
            "alg": "RS256",
        });
        match (jwk.as_object_mut(), extra) {
            (Some(map), Value::Object(extra)) => map.extend(extra),
            _ => unreachable!("test fixture shape"),
        }
        jwk
    }

    #[test]
    fn redirect_uris_accept_absolute_https() {
        assert!(redirect_uris(&["https://app.ahaqqu.com/cb".to_owned()]).is_ok());
        assert!(redirect_uris(&["http://127.0.0.1:9000/cb".to_owned()]).is_ok());
        assert!(redirect_uris(&[]).is_ok()); // emptiness is the handler's rule
    }

    #[test]
    fn redirect_uris_reject_relative_and_wrong_scheme() {
        assert!(redirect_uris(&["/cb".to_owned()]).is_err());
        assert!(redirect_uris(&["not a url".to_owned()]).is_err());
        assert!(redirect_uris(&["ftp://app.ahaqqu.com/cb".to_owned()]).is_err());
        assert!(redirect_uris(&["app.ahaqqu.com/cb".to_owned()]).is_err());
    }

    #[test]
    fn public_jwk_accepts_rsa_and_ec() {
        assert!(public_jwk(&rsa_jwk(json!({}))).is_ok());
        assert!(public_jwk(&json!({
            "kty": "EC", "crv": "P-256",
            "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
            "y": "4Etl6SRW2YiLUrN5nfvqKfHTD2LnKb13oRfNy3SVbE0",
            "alg": "ES256",
        }))
        .is_ok());
    }

    #[test]
    fn public_jwk_rejects_private_leak_symmetric_and_missing_alg() {
        // Private key material is never accepted on a public JWK.
        assert!(public_jwk(&rsa_jwk(json!({ "d": "leaked-private-member" }))).is_err());
        // Symmetric / unknown key types are not public-key clients.
        assert!(public_jwk(&json!({ "kty": "oct", "k": "symmetric", "alg": "HS256" })).is_err());
        // An RSA key without alg is rejected: client auth needs a declared alg.
        let mut no_alg = rsa_jwk(json!({}));
        if let Some(map) = no_alg.as_object_mut() {
            map.remove("alg");
        }
        assert!(public_jwk(&no_alg).is_err());
        assert!(
            public_jwk(&json!({ "kty": "RSA", "n": "x", "e": "y", "alg": "RS256", "d": "z" }))
                .is_err()
        );
    }
}
