//! `users` table: canonical identity (§4.8).
//!
//! The Google `subject` is the upsert join key — never email (§4.6/D11).

use sqlx::SqlitePool;
use time::OffsetDateTime;

use crate::error::AppResult;

pub struct GoogleIdentity {
    pub subject: String,
    pub email: String,
    pub email_verified: bool,
    pub name: Option<String>,
    pub picture: Option<String>,
}

pub struct User {
    pub id: i64,
    pub sub: String,
    pub email: String,
    pub name: Option<String>,
    pub picture: Option<String>,
}

fn now_iso8601() -> String {
    OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

/// Create-or-update by `google_subject`, returning the stable identity.
/// The `sub` minted at creation is immutable and never reissued (§4.6).
///
/// Tombstone guard (§4.9 item 15 / D12): if the subject's row was purged,
/// a fresh row is created with a NEW sub — and a live tombstone proves the
/// old sub must never come back. If a pre-existing row somehow still holds
/// the retired sub (data corruption / restore accident), fail closed rather
/// than resurrect the deleted identity.
pub async fn upsert_google_user(pool: &SqlitePool, identity: &GoogleIdentity) -> AppResult<User> {
    if let Some(retired_sub) =
        crate::store::deletions::tombstone_of(pool, &identity.subject).await?
    {
        let existing = by_google_subject(pool, &identity.subject).await?;
        if existing.map(|u| u.sub == retired_sub).unwrap_or(false) {
            return Err(crate::error::AppError::internal(
                "deleted identity resurrection refused: retired sub re-linked (§4.9 item 15)",
            ));
        }
    }
    let now = now_iso8601();
    let row = sqlx::query_as::<_, (i64, String, String, Option<String>, Option<String>)>(
        "INSERT INTO users (sub, google_subject, email, email_verified, name, picture, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT(google_subject) DO UPDATE SET \
           email = excluded.email, \
           email_verified = excluded.email_verified, \
           name = excluded.name, \
           picture = excluded.picture, \
           updated_at = excluded.updated_at \
         RETURNING id, sub, email, name, picture",
    )
    .bind(crate::util::new_ulid())
    .bind(&identity.subject)
    .bind(&identity.email)
    .bind(identity.email_verified as i64)
    .bind(&identity.name)
    .bind(&identity.picture)
    .bind(&now)
    .bind(&now)
    .fetch_one(pool)
    .await?;
    Ok(User {
        id: row.0,
        sub: row.1,
        email: row.2,
        name: row.3,
        picture: row.4,
    })
}

/// Lookup by internal id (used for session rendering).
pub async fn by_id(pool: &SqlitePool, id: i64) -> AppResult<Option<User>> {
    let row = sqlx::query_as::<_, (i64, String, String, Option<String>, Option<String>)>(
        "SELECT id, sub, email, name, picture FROM users WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|row| User {
        id: row.0,
        sub: row.1,
        email: row.2,
        name: row.3,
        picture: row.4,
    }))
}

/// Lookup by canonical `sub` (token issuance path).
pub async fn by_sub(pool: &SqlitePool, sub: &str) -> AppResult<Option<User>> {
    let row = sqlx::query_as::<_, (i64, String, String, Option<String>, Option<String>)>(
        "SELECT id, sub, email, name, picture FROM users WHERE sub = ?",
    )
    .bind(sub)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|row| User {
        id: row.0,
        sub: row.1,
        email: row.2,
        name: row.3,
        picture: row.4,
    }))
}

/// Lookup by Google subject (deletion-cascade confirmation path).
pub async fn by_google_subject(pool: &SqlitePool, google_subject: &str) -> AppResult<Option<User>> {
    let row = sqlx::query_as::<_, (i64, String, String, Option<String>, Option<String>)>(
        "SELECT id, sub, email, name, picture FROM users WHERE google_subject = ?",
    )
    .bind(google_subject)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|row| User {
        id: row.0,
        sub: row.1,
        email: row.2,
        name: row.3,
        picture: row.4,
    }))
}
