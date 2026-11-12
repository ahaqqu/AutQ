//! `app_grants` table (§4.6): the coarse per-app kill switch
//! (`subject × client_id × status`). v1 default is allow-by-absence — every
//! *-Q app is open to anyone who signs in; a `denied` row blocks authorize
//! for that subject+client pair without a code deploy.

use sqlx::SqlitePool;
use time::OffsetDateTime;

use crate::error::AppResult;

/// `Ok(true)` = allowed (no row or status=allow); `Ok(false)` = kill switch.
pub async fn authorize_allowed(
    pool: &SqlitePool,
    subject: &str,
    client_id: &str,
) -> AppResult<bool> {
    let status: Option<(String,)> =
        sqlx::query_as("SELECT status FROM app_grants WHERE subject = ? AND client_id = ?")
            .bind(subject)
            .bind(client_id)
            .fetch_optional(pool)
            .await?;
    Ok(status.map(|(s,)| s != "denied").unwrap_or(true))
}

pub async fn set(pool: &SqlitePool, subject: &str, client_id: &str, status: &str) -> AppResult<()> {
    let now = OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());
    sqlx::query(
        "INSERT INTO app_grants (subject, client_id, status, created_at) VALUES (?, ?, ?, ?) \
         ON CONFLICT(subject, client_id) DO UPDATE SET status = excluded.status",
    )
    .bind(subject)
    .bind(client_id)
    .bind(status)
    .bind(now)
    .execute(pool)
    .await?;
    Ok(())
}
