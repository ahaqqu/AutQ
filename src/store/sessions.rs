//! `session_owners` table: which user a tower-sessions session row belongs to.
//!
//! tower-sessions' own store table keeps opaque session data; this index is
//! the queryable side used by logout cleanup and the deletion cascade
//! (§4.9 item 8).

use sqlx::SqlitePool;

use crate::error::AppResult;

pub async fn bind(pool: &SqlitePool, session_id: &str, user_id: i64) -> AppResult<()> {
    sqlx::query("INSERT OR REPLACE INTO session_owners (session_id, user_id) VALUES (?, ?)")
        .bind(session_id)
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn unbind(pool: &SqlitePool, session_id: &str) -> AppResult<()> {
    sqlx::query("DELETE FROM session_owners WHERE session_id = ?")
        .bind(session_id)
        .execute(pool)
        .await?;
    Ok(())
}
