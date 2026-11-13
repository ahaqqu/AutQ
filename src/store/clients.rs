//! `clients` table (§4.6): registered relying parties and service clients.
//! Registration/revocation are admin operations (the sealed `/internal/admin`
//! path); secrets are stored only as SHA-256 hashes (§4.8).

use serde::Serialize;
use sqlx::SqlitePool;
use time::OffsetDateTime;

use crate::error::AppResult;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Rp,
    Service,
}

impl Kind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Kind::Rp => "rp",
            Kind::Service => "service",
        }
    }

    pub fn parse(value: &str) -> Option<Kind> {
        match value {
            "rp" => Some(Kind::Rp),
            "service" => Some(Kind::Service),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct NewClient {
    pub client_id: String,
    pub kind: Kind,
    pub redirect_uris: Vec<String>,
    pub scopes: Vec<String>,
    pub audiences: Vec<String>,
    /// SHA-256 hex of the client secret (service clients only); the plaintext
    /// is shown to the operator exactly once at registration.
    pub secret_hash: Option<String>,
    /// Serialized public JWK for `private_key_jwt` client auth (A6, D14).
    pub public_jwk: Option<String>,
    pub skip_consent: bool,
    pub pkce_required: bool,
}

#[derive(Debug, Clone)]
pub struct Client {
    pub client_id: String,
    pub kind: Kind,
    pub redirect_uris: Vec<String>,
    pub scopes: Vec<String>,
    pub audiences: Vec<String>,
    pub skip_consent: bool,
    /// Invariant-hardcoded (§4.9): PKCE S256 is required for every client at
    /// /authorize regardless of this flag. The column stays for schema
    /// stability; nothing branches on it.
    pub pkce_required: bool,
    pub revoked: bool,
    /// SHA-256 hex of the service secret — internal use only (auth compare);
    /// this struct is never serialized to a response.
    pub secret_hash: Option<String>,
    /// Registered public JWK for private_key_jwt (A6, D14) — internal only.
    pub public_jwk: Option<String>,
}

impl Client {
    /// Service clients are non-interactive: they never appear in /authorize.
    pub fn is_service(&self) -> bool {
        self.kind == Kind::Service
    }
}

fn now_iso8601() -> String {
    OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

pub async fn insert(pool: &SqlitePool, client: &NewClient) -> AppResult<()> {
    sqlx::query(
        "INSERT INTO clients \
         (client_id, redirect_uris, scopes, skip_consent, pkce_required, created_at, \
          kind, audiences, secret_hash, public_jwk) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&client.client_id)
    .bind(serde_json::to_string(&client.redirect_uris).map_err(crate::error::AppError::internal)?)
    .bind(serde_json::to_string(&client.scopes).map_err(crate::error::AppError::internal)?)
    .bind(client.skip_consent as i64)
    .bind(client.pkce_required as i64)
    .bind(now_iso8601())
    .bind(client.kind.as_str())
    .bind(serde_json::to_string(&client.audiences).map_err(crate::error::AppError::internal)?)
    .bind(&client.secret_hash)
    .bind(&client.public_jwk)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn find(pool: &SqlitePool, client_id: &str) -> AppResult<Option<Client>> {
    let row = sqlx::query_as::<_, (String, String, String, String, String, i64, i64, Option<String>, Option<String>, Option<String>)>(
        "SELECT client_id, kind, redirect_uris, scopes, audiences, skip_consent, pkce_required, revoked_at, secret_hash, public_jwk \
         FROM clients WHERE client_id = ?",
    )
    .bind(client_id)
    .fetch_optional(pool)
    .await?;
    let Some((
        client_id,
        kind,
        redirect_uris_json,
        scopes_json,
        audiences_json,
        skip_consent,
        pkce_required,
        revoked_at,
        secret_hash,
        public_jwk,
    )) = row
    else {
        return Ok(None);
    };
    let kind = Kind::parse(&kind).ok_or_else(|| {
        crate::error::AppError::internal(format!("client {client_id} has unknown kind {kind:?}"))
    })?;
    Ok(Some(Client {
        client_id,
        kind,
        redirect_uris: serde_json::from_str(&redirect_uris_json)
            .map_err(crate::error::AppError::internal)?,
        scopes: serde_json::from_str(&scopes_json).map_err(crate::error::AppError::internal)?,
        audiences: serde_json::from_str(&audiences_json)
            .map_err(crate::error::AppError::internal)?,
        skip_consent: skip_consent != 0,
        pkce_required: pkce_required != 0,
        revoked: revoked_at.is_some(),
        secret_hash,
        public_jwk,
    }))
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct ClientSummary {
    pub client_id: String,
    pub kind: String,
    pub redirect_uris: String,
    pub scopes: String,
    pub audiences: String,
    pub revoked_at: Option<String>,
    pub created_at: String,
}

/// Registry listing for the admin surface (never includes secret hashes).
pub async fn list(pool: &SqlitePool) -> AppResult<Vec<ClientSummary>> {
    Ok(sqlx::query_as::<_, ClientSummary>(
        "SELECT client_id, kind, redirect_uris, scopes, audiences, revoked_at, created_at \
         FROM clients ORDER BY created_at, client_id",
    )
    .fetch_all(pool)
    .await?)
}

/// Revocation (§4.7 item 4): the row is disabled; issued tokens die within
/// their TTL. Returns whether a row was revoked.
pub async fn revoke(pool: &SqlitePool, client_id: &str) -> AppResult<bool> {
    let result =
        sqlx::query("UPDATE clients SET revoked_at = ? WHERE client_id = ? AND revoked_at IS NULL")
            .bind(now_iso8601())
            .bind(client_id)
            .execute(pool)
            .await?;
    Ok(result.rows_affected() == 1)
}

/// Exact-match check (§4.9 item 2): no prefixes, no wildcards.
pub fn redirect_allowed(client: &Client, redirect_uri: &str) -> bool {
    client.redirect_uris.iter().any(|uri| uri == redirect_uri)
}

/// Granted scopes = requested ∩ registered (§1: openid email profile).
pub fn intersect_scopes(client: &Client, requested: &str) -> Vec<String> {
    requested
        .split(['+', ' '])
        .filter(|s| !s.is_empty())
        .filter(|s| client.scopes.iter().any(|allowed| allowed == s))
        .map(str::to_owned)
        .collect()
}

/// SHA-256 hex of a client secret — the only form ever persisted (§4.8).
pub fn secret_hash_of(secret: &str) -> String {
    use sha2::{Digest, Sha256};
    crate::util::hex(&Sha256::digest(secret.as_bytes()))
}

/// Generate a 256-bit URL-safe client secret; returns (plaintext, hash).
pub fn generate_secret() -> (String, String) {
    let secret = crate::util::b64url_encode(&crate::util::random_bytes(32));
    let hash = secret_hash_of(&secret);
    (secret, hash)
}
