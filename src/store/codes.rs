//! `auth_codes` table (§4.8): codes stored hashed; single-use consumption is
//! transactional with an affected-row-count check — a read-then-write check
//! would be a code-replay race (§4.9 item 13, T1).

use sqlx::SqlitePool;
use time::OffsetDateTime;

use crate::error::AppResult;

pub const CODE_TTL_SECS: i64 = 60; // T1: short-lived codes

pub struct NewAuthCode {
    pub code_hash: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub pkce_challenge: String,
    pub subject: String,
    pub scope: String,
    pub nonce: Option<String>,
    /// When the upstream authentication happened (epoch secs) — the session
    /// creation time, not the code-mint time (OIDC Core §2).
    pub auth_time: i64,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AuthCode {
    pub client_id: String,
    pub redirect_uri: String,
    pub pkce_challenge: String,
    pub subject: String,
    pub scope: String,
    pub nonce: Option<String>,
    pub expires_at: i64,
    pub consumed: i64,
    pub auth_time: i64,
}

pub async fn insert(pool: &SqlitePool, code: &NewAuthCode, now_unix: i64) -> AppResult<()> {
    let now = OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());
    sqlx::query(
        "INSERT INTO auth_codes \
         (code_hash, client_id, redirect_uri, pkce_challenge, subject, scope, nonce, expires_at, consumed, created_at, auth_time) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)",
    )
    .bind(&code.code_hash)
    .bind(&code.client_id)
    .bind(&code.redirect_uri)
    .bind(&code.pkce_challenge)
    .bind(&code.subject)
    .bind(&code.scope)
    .bind(&code.nonce)
    .bind(now_unix + CODE_TTL_SECS)
    .bind(now)
    .bind(code.auth_time)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn find(pool: &SqlitePool, code_hash: &str) -> AppResult<Option<AuthCode>> {
    let row = sqlx::query_as::<_, AuthCode>(
        "SELECT client_id, redirect_uri, pkce_challenge, subject, scope, nonce, expires_at, consumed, auth_time \
         FROM auth_codes WHERE code_hash = ?",
    )
    .bind(code_hash)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// Hourly sweeper support (§4.8): expired codes are dead weight (T1: the TTL
/// is 60 seconds) — delete them so the table does not grow unbounded.
pub async fn delete_expired(pool: &SqlitePool) -> AppResult<u64> {
    let now = crate::oidc::token::now_unix() as i64;
    let result = sqlx::query("DELETE FROM auth_codes WHERE expires_at < ?")
        .bind(now)
        .execute(pool)
        .await?;
    Ok(result.rows_affected())
}

/// Consume-and-issue discipline (§4.9 item 13): flip `consumed` inside the
/// caller's transaction; the affected row count is the single-use verdict.
/// Expiry rides in the same predicate, so the verdict is atomic on both
/// state bits — the pre-transaction check in the route is a fast path, not
/// the gate: a code whose TTL lapses between the read and this UPDATE
/// cannot be consumed (audit 2026-11-15 L1).
pub async fn consume_in_tx(
    tx: &mut sqlx::SqliteConnection,
    code_hash: &str,
    now_unix: i64,
) -> AppResult<bool> {
    let result = sqlx::query(
        "UPDATE auth_codes SET consumed = 1 \
         WHERE code_hash = ? AND consumed = 0 AND expires_at >= ?",
    )
    .bind(code_hash)
    .bind(now_unix)
    .execute(tx)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Mint a fresh authorization code (256-bit) and return (code, hash).
pub fn generate() -> (String, String) {
    let raw = crate::util::b64url_encode(&crate::util::random_bytes(32));
    let hash = code_hash_of(&raw);
    (raw, hash)
}

/// SHA-256 of the raw code — raw codes never touch the database.
pub fn code_hash_of(raw: &str) -> String {
    use sha2::{Digest, Sha256};
    crate::util::hex(&Sha256::digest(raw.as_bytes()))
}
