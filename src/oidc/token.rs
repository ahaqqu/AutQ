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
