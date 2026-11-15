//! Service-client authentication (§4.7, D14): `private_key_jwt` **preferred**
//! (asymmetric client auth — nothing guessable), `client_secret_basic` as
//! the documented fallback. A shared client secret is a *rotated* version of
//! the secret this design exists to delete, so it is the compatibility path,
//! never the default.

use base64::Engine;
use jsonwebtoken::jwk::Jwk;
use serde::Deserialize;

use crate::error::{AppError, AppResult};
use crate::store::clients;

const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// Assertion lifetime guard (RFC 7523 §5.2 style): assertions live ≤ 1 hour.
const MAX_ASSERTION_LIFETIME_SECS: u64 = 3600;
const CLOCK_LEEWAY_SECS: u64 = 60;

pub enum ClientCredential {
    /// `client_secret_basic`: (client_id from the username part, secret),
    /// verified against the stored SHA-256 hash (constant-time).
    Secret { client_id: String, secret: String },
    /// `private_key_jwt`: the client_id is the assertion's `iss`/`sub`.
    PrivateKeyJwt(String),
}

impl ClientCredential {
    /// Lookup hint for the registry row: the Basic username, or the
    /// assertion's `iss` decoded WITHOUT verification (the hint only selects
    /// the row; signature verification decides everything).
    pub fn client_id_hint(&self) -> Option<String> {
        match self {
            ClientCredential::Secret { client_id, .. } => Some(client_id.clone()),
            ClientCredential::PrivateKeyJwt(assertion) => {
                let payload = assertion.split('.').nth(1)?;
                let raw = crate::util::b64url_decode(payload).ok()?;
                let value: serde_json::Value = serde_json::from_slice(&raw).ok()?;
                value.get("iss")?.as_str().map(str::to_owned)
            }
        }
    }
}

/// Extract the client credential from the Basic header + form fields.
pub fn extract(
    basic_header: Option<&str>,
    form: &std::collections::HashMap<String, String>,
) -> AppResult<Option<ClientCredential>> {
    if let Some(assertion_type) = form.get("client_assertion_type") {
        if assertion_type != ASSERTION_TYPE {
            return Err(AppError::BadRequest(
                "unsupported client_assertion_type".to_owned(),
            ));
        }
        let assertion = form
            .get("client_assertion")
            .ok_or_else(|| AppError::BadRequest("client_assertion missing".to_owned()))?;
        return Ok(Some(ClientCredential::PrivateKeyJwt(assertion.clone())));
    }
    if form.contains_key("client_secret") {
        return Err(AppError::BadRequest(
            "client_secret_post is not supported; use client_secret_basic or private_key_jwt"
                .to_owned(),
        ));
    }
    if let Some(basic) = basic_header {
        let encoded = basic
            .strip_prefix("Basic ")
            .ok_or_else(|| AppError::BadRequest("unsupported Authorization scheme".to_owned()))?;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(encoded.trim())
            .map_err(|_| AppError::BadRequest("malformed Basic credentials".to_owned()))?;
        let credentials = String::from_utf8(raw)
            .map_err(|_| AppError::BadRequest("malformed Basic credentials".to_owned()))?;
        let (client_id, secret) = credentials
            .split_once(':')
            .ok_or_else(|| AppError::BadRequest("malformed Basic credentials".to_owned()))?;
        return Ok(Some(ClientCredential::Secret {
            client_id: client_id.to_owned(),
            secret: secret.to_owned(),
        }));
    }
    Ok(None)
}

/// Authenticate a service client. Any mismatch fails closed with the same
/// error (no oracle between "unknown", "revoked", and "bad credentials").
pub fn authenticate(
    client: &clients::Client,
    form_client_id: Option<&str>,
    credential: Option<ClientCredential>,
    issuer: &str,
) -> AppResult<()> {
    let Some(credential) = credential else {
        return Err(AppError::BadRequest(
            "client authentication required".to_owned(),
        ));
    };
    match credential {
        ClientCredential::Secret { client_id, secret } => {
            if let Some(given_id) = form_client_id {
                if given_id != client.client_id {
                    return Err(AppError::Unauthorized);
                }
            }
            if client_id != client.client_id {
                return Err(AppError::Unauthorized);
            }
            let Some(expected_hash) = client.secret_hash.as_deref() else {
                return Err(AppError::Unauthorized);
            };
            if !crate::util::ct_eq(
                expected_hash.as_bytes(),
                clients::secret_hash_of(&secret).as_bytes(),
            ) {
                return Err(AppError::Unauthorized);
            }
            Ok(())
        }
        ClientCredential::PrivateKeyJwt(assertion) => {
            verify_private_key_jwt(client, form_client_id, &assertion, issuer)
        }
    }
}

/// JWA name (RS256/ES256/PS256) as the JWK registry serializes it.
fn alg_name(alg: Option<jsonwebtoken::jwk::KeyAlgorithm>) -> Option<String> {
    alg.and_then(|alg| serde_json::to_value(alg).ok())
        .and_then(|v| v.as_str().map(str::to_owned))
}

fn alg_name_from_header(alg: jsonwebtoken::Algorithm) -> String {
    serde_json::to_value(alg)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

#[derive(Debug, Deserialize)]
struct AssertionClaims {
    iss: String,
    sub: String,
    #[allow(dead_code)]
    aud: serde_json::Value,
    exp: u64,
    /// Required (validated in `required_spec_claims` below): without it the
    /// lifetime guard would silently pass assertions that omit it (L4).
    iat: u64,
}

/// Verify a `private_key_jwt` client assertion (RFC 7523): signature against
/// the registered public JWK, `iss`/`sub` == client_id, `aud` == issuer (or
/// the token endpoint), lifetime ≤ 1 h, not expired, alg pinned to the
/// key's registered algorithm (`none`/HS* impossible via the JWK).
///
/// Known v1 limitation: jti replay detection (RFC 7523 §5.2 recommends a
/// replay window) is NOT implemented — a captured assertion can be replayed
/// until it expires, at most MAX_ASSERTION_LIFETIME_SECS. Acceptable behind
/// TLS for v1; a replay cache would add state and cleanup for little gain at
/// these lifetimes.
fn verify_private_key_jwt(
    client: &clients::Client,
    form_client_id: Option<&str>,
    assertion: &str,
    issuer: &str,
) -> AppResult<()> {
    let Some(public_jwk_json) = client.public_jwk.as_ref() else {
        return Err(AppError::Unauthorized);
    };
    let jwk: Jwk = serde_json::from_str(public_jwk_json)
        .map_err(|_| AppError::internal("registered public_jwk is not a valid JWK"))?;

    let header = jsonwebtoken::decode_header(assertion).map_err(|_| AppError::Unauthorized)?;
    // Compare the JWA names (RS256/ES256/PS256) as serialized strings.
    let registered_alg = alg_name(jwk.common.key_algorithm);
    if registered_alg.as_deref() != Some(alg_name_from_header(header.alg).as_str()) {
        return Err(AppError::Unauthorized);
    }

    let mut validation = jsonwebtoken::Validation::new(header.alg);
    validation.validate_exp = true;
    validation.leeway = CLOCK_LEEWAY_SECS;
    validation.validate_aud = true;
    validation.set_audience(&[issuer, &format!("{issuer}/token")]);
    validation.set_issuer(&[&client.client_id]);
    // `iat` is required: an assertion without it would otherwise bypass the
    // ≤ 1 h lifetime window below, leaving `exp` as the only bound (L4).
    validation.required_spec_claims = ["exp", "iss", "sub", "aud", "iat"]
        .into_iter()
        .map(String::from)
        .collect();

    let token_data = jsonwebtoken::decode::<AssertionClaims>(
        assertion,
        &jsonwebtoken::DecodingKey::from_jwk(&jwk).map_err(|_| AppError::Unauthorized)?,
        &validation,
    )
    .map_err(|_| AppError::Unauthorized)?;
    let claims = token_data.claims;

    if claims.iss != client.client_id || claims.sub != client.client_id {
        return Err(AppError::Unauthorized);
    }
    if let Some(form_id) = form_client_id {
        if form_id != client.client_id {
            return Err(AppError::Unauthorized);
        }
    }
    // RFC 7523 §5.2 posture: lifetime ≤ 1 h, and `iat` must not outlive
    // `exp` (a future `iat` would saturate the subtraction to zero).
    if claims.iat > claims.exp
        || claims.exp.saturating_sub(claims.iat) > MAX_ASSERTION_LIFETIME_SECS
    {
        return Err(AppError::Unauthorized);
    }
    Ok(())
}
