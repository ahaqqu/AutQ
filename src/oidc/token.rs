//! ID token issuance (§4.4): RS256, 5-minute TTL, `nonce` echo (D6),
//! identity claims only — no access token is issued to interactive clients
//! (D5), so no `at_hash` is needed.

use crate::error::AppResult;
use crate::oidc::keys::SigningKey;

/// ID token TTL (§4.4: 5 minutes).
pub const ID_TOKEN_TTL_SECS: u64 = 300;

/// ID token claims for the first-party profile (§4.4): `iss`, `aud`, stable
/// `sub` (ULID), identity projection, `nonce` echo, `iat`/`exp`, `auth_time`.
#[derive(Debug, serde::Serialize)]
pub struct IdTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    pub email: String,
    pub email_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,
    pub iat: u64,
    pub exp: u64,
    pub auth_time: u64,
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Everything an ID token carries, gathered at the call site.
pub struct MintParams<'a> {
    pub issuer: &'a str,
    pub client_id: &'a str,
    pub subject: &'a str,
    pub email: &'a str,
    pub email_verified: bool,
    pub name: Option<&'a str>,
    pub picture: Option<&'a str>,
    pub nonce: Option<&'a str>,
    pub auth_time: u64,
}

/// m2m access-token claims (§4.4): audience-scoped, service identity,
/// explicit scopes. Verified locally by the resource server against the
/// same JWKS (§4.7 step 3) — AutQ is never in the per-request path.
#[derive(Debug, serde::Serialize)]
pub struct AccessTokenClaims {
    pub iss: String,
    /// The service identity (`sub=<service_id>`).
    pub sub: String,
    pub client_id: String,
    /// Target service(s); enforced by the resource server.
    pub aud: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub scope: String,
    pub iat: u64,
    pub exp: u64,
    pub jti: String,
}

pub const M2M_TOKEN_TTL_CAP_SECS: u64 = 900;

/// Build + sign a client_credentials access token. Returns (token, exp).
pub fn mint_access_token(
    key: &SigningKey,
    issuer: &str,
    client_id: &str,
    audiences: &[String],
    scope: &str,
    ttl_secs: u64,
) -> AppResult<(String, u64)> {
    let iat = now_unix();
    let ttl = ttl_secs.min(M2M_TOKEN_TTL_CAP_SECS);
    let exp = iat + ttl;
    let claims = AccessTokenClaims {
        iss: issuer.to_owned(),
        sub: client_id.to_owned(),
        client_id: client_id.to_owned(),
        aud: audiences.to_vec(),
        scope: scope.to_owned(),
        iat,
        exp,
        jti: crate::util::b64url_encode(&crate::util::random_bytes(16)),
    };
    let token = key.sign(&claims)?;
    Ok((token, ttl))
}

/// Build claims and sign them with the current key. Returns the token and
/// its TTL in seconds (the value served as `expires_in`).
pub fn mint_id_token(key: &SigningKey, p: MintParams<'_>) -> AppResult<(String, u64)> {
    let iat = now_unix();
    let exp = iat + ID_TOKEN_TTL_SECS;
    let claims = IdTokenClaims {
        iss: p.issuer.to_owned(),
        sub: p.subject.to_owned(),
        aud: p.client_id.to_owned(),
        nonce: p.nonce.map(str::to_owned),
        email: p.email.to_owned(),
        email_verified: p.email_verified,
        name: p.name.map(str::to_owned),
        picture: p.picture.map(str::to_owned),
        iat,
        exp,
        auth_time: p.auth_time,
    };
    let token = key.sign(&claims)?;
    // RFC 6749 §5.1: `expires_in` is a lifetime in seconds, not a timestamp.
    Ok((token, ID_TOKEN_TTL_SECS))
}
