//! Deletion cascade (§4.9 item 8, D12, §9.11): purge the canonical identity
//! and tombstone the `google_subject → sub` mapping.
//!
//! Three rules compose (Rev 2 §4.6):
//! 1. `sub` is immutable and never reissued;
//! 2. deletion purges the canonical identity (GDPR story);
//! 3. therefore deletion **tombstones** the mapping for a retention window
//!    and a returning account is issued a **new** `sub` — never the old
//!    one, which would silently resurrect app projections.

use sqlx::SqlitePool;

use crate::error::AppResult;
use crate::util::time;

/// Tombstone retention (§9.11): 90 days of paranoia, then the row is
/// purgeable by the retention sweep.
pub const TOMBSTONE_RETENTION_DAYS: i64 = 90;

pub struct PurgeResult {
    pub user_id: i64,
    pub sub: String,
    pub sessions_unbound: u64,
    pub session_blobs_deleted: u64,
    pub codes_invalidated: u64,
    pub grants_purged: u64,
    pub tombstoned: bool,
}

fn now_unix() -> i64 {
    crate::oidc::token::now_unix() as i64
}

fn google_subject_hash(google_subject: &str) -> String {
    use sha2::{Digest, Sha256};
    crate::util::hex(&Sha256::digest(google_subject.as_bytes()))
}

/// Delete the canonical identity for a Google subject: user row, session
/// bindings AND their tower-sessions blobs, all
/// authorization codes, all app grants — and tombstone the mapping.
/// Transactional: all-or-nothing (§4.9 item 1: no partial purges).
pub async fn purge_by_google_subject(
    pool: &SqlitePool,
    google_subject: &str,
) -> AppResult<Option<PurgeResult>> {
    let mut tx = pool.begin().await?;

    let Some((user_id, sub)) =
        sqlx::query_as::<_, (i64, String)>("SELECT id, sub FROM users WHERE google_subject = ?")
            .bind(google_subject)
            .fetch_optional(&mut *tx)
            .await?
    else {
        return Ok(None);
    };

    // Collect the SSO session ids BEFORE dropping their owner rows, so the
    // tower-sessions blobs can be deleted in this same transaction.
    let session_ids: Vec<(String,)> =
        sqlx::query_as("SELECT session_id FROM session_owners WHERE user_id = ?")
            .bind(user_id)
            .fetch_all(&mut *tx)
            .await?;

    let sessions_unbound = sqlx::query("DELETE FROM session_owners WHERE user_id = ?")
        .bind(user_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();

    // The session blobs themselves: leaving them would keep the browser
    // authenticated until the sliding TTL dies (7d) — the purge must be
    // effective immediately. SCHEMA COUPLING: this table is created by
    // `SqliteStore::migrate()` (tower-sessions-sqlx-store 0.16) with the
    // default table name `tower_sessions` (`id text primary key, data blob,
    // expiry_date integer`); both main() and the tests build the store via
    // `SqliteStore::new`, which fixes that name. If the store is ever built
    // with `with_table_name`, this statement must follow.
    let mut session_blobs_deleted = 0u64;
    for (session_id,) in &session_ids {
        session_blobs_deleted += sqlx::query("DELETE FROM tower_sessions WHERE id = ?")
            .bind(session_id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    }

    // Authorization codes carry the raw subject; purge them so a live code
    // cannot mint a token for the retired sub.
    let codes_invalidated = sqlx::query("DELETE FROM auth_codes WHERE subject = ?")
        .bind(&sub)
        .execute(&mut *tx)
        .await?
        .rows_affected();

    let grants_purged = sqlx::query("DELETE FROM app_grants WHERE subject = ?")
        .bind(&sub)
        .execute(&mut *tx)
        .await?
        .rows_affected();

    sqlx::query("DELETE FROM users WHERE id = ?")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;

    // Tombstone (hash at rest — no raw identifiers, §4.9 item 5 posture).
    sqlx::query(
        "INSERT OR REPLACE INTO deleted_subjects (google_subject_hash, retired_sub, deleted_at, expires_at) \
         VALUES (?, ?, ?, ?)",
    )
    .bind(google_subject_hash(google_subject))
    .bind(&sub)
    .bind(time::now_iso8601())
    .bind(now_unix() + TOMBSTONE_RETENTION_DAYS * 24 * 3600)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(Some(PurgeResult {
        user_id,
        sub,
        sessions_unbound,
        session_blobs_deleted,
        codes_invalidated,
        grants_purged,
        tombstoned: true,
    }))
}

/// Is this Google subject tombstoned (recently deleted)? Returns the retired
/// sub if the tombstone is live.
pub async fn tombstone_of(pool: &SqlitePool, google_subject: &str) -> AppResult<Option<String>> {
    let row: Option<(String, i64)> = sqlx::query_as(
        "SELECT retired_sub, expires_at FROM deleted_subjects WHERE google_subject_hash = ?",
    )
    .bind(google_subject_hash(google_subject))
    .fetch_optional(pool)
    .await?;
    let Some((retired_sub, expires_at)) = row else {
        return Ok(None);
    };
    if expires_at < now_unix() {
        return Ok(None); // retention elapsed: the tombstone is purgeable/ignored
    }
    Ok(Some(retired_sub))
}

/// Retention sweep: drop expired tombstones. Run by the hourly DB sweeper
/// (`routes::spawn_db_sweeper`, A3/A10) — not an A7 timer.
pub async fn sweep_expired_tombstones(pool: &SqlitePool) -> AppResult<u64> {
    let deleted = sqlx::query("DELETE FROM deleted_subjects WHERE expires_at < ?")
        .bind(now_unix())
        .execute(pool)
        .await?
        .rows_affected();
    Ok(deleted)
}
