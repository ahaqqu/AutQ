//! `oidc_keys` table (§4.8): JWKS versioning — public halves only.
//!
//! `sync` is run at boot: it registers newly-seen `kid`s (audited by the
//! caller as `key.added`), and stamps `retired_at` on keys whose files have
//! disappeared (the rotation runbook's "remove old key" step, audited as
//! `key.retired`). `not_before` gives the authoritative oldest→newest
//! publication order across restarts.

use sqlx::SqlitePool;
use time::OffsetDateTime;

use crate::error::AppResult;
use crate::oidc::keys::SigningKey;

pub struct KeyEvent {
    pub kid: String,
    pub kind: KeyEventKind,
}

pub enum KeyEventKind {
    Added,
    /// A previously retired key file reappeared: retirement cleared, audited
    /// so the lifecycle trail stays complete.
    ReAdded,
    Retired,
}

fn now_iso8601() -> String {
    OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

/// Register current keys, retire missing ones. Returns the audit events.
pub async fn sync(pool: &SqlitePool, keys: &[SigningKey]) -> AppResult<Vec<KeyEvent>> {
    let now = now_iso8601();
    let mut events = Vec::new();

    for key in keys {
        let exists: Option<(String,)> = sqlx::query_as("SELECT kid FROM oidc_keys WHERE kid = ?")
            .bind(key.kid())
            .fetch_optional(pool)
            .await?;
        if exists.is_some() {
            // Key returned after having been retired: clear the stamp — the
            // runbook treats re-adding a file as a re-publication — and audit
            // it so the lifecycle trail stays complete.
            let cleared = sqlx::query(
                "UPDATE oidc_keys SET retired_at = NULL WHERE kid = ? AND retired_at IS NOT NULL",
            )
            .bind(key.kid())
            .execute(pool)
            .await?;
            if cleared.rows_affected() > 0 {
                events.push(KeyEvent {
                    kid: key.kid().to_owned(),
                    kind: KeyEventKind::ReAdded,
                });
            }
            continue;
        }
        sqlx::query(
            "INSERT INTO oidc_keys (kid, alg, public_jwk, not_before) VALUES (?, 'RS256', ?, ?)",
        )
        .bind(key.kid())
        .bind(serde_json::to_string(key.public_jwk()).map_err(crate::error::AppError::internal)?)
        .bind(&now)
        .execute(pool)
        .await?;
        events.push(KeyEvent {
            kid: key.kid().to_owned(),
            kind: KeyEventKind::Added,
        });
    }

    // Retire everything whose file is gone (stamped once).
    let retired: Vec<(String,)> =
        sqlx::query_as("SELECT kid FROM oidc_keys WHERE retired_at IS NULL")
            .fetch_all(pool)
            .await?;
    let current: std::collections::HashSet<&str> = keys.iter().map(|k| k.kid()).collect();
    for (kid,) in retired {
        if !current.contains(kid.as_str()) {
            sqlx::query("UPDATE oidc_keys SET retired_at = ? WHERE kid = ? AND retired_at IS NULL")
                .bind(&now)
                .bind(&kid)
                .execute(pool)
                .await?;
            events.push(KeyEvent {
                kid,
                kind: KeyEventKind::Retired,
            });
        }
    }

    Ok(events)
}

/// `kid`s ordered oldest → newest by first publication (§4.4 overlap order).
/// Rowid order is insertion order: `sync` inserts in keyring order, and a
/// re-added retired key keeps its original row (original publication order).
pub async fn order_oldest_first(pool: &SqlitePool) -> AppResult<Vec<String>> {
    let rows: Vec<(String,)> = sqlx::query_as("SELECT kid FROM oidc_keys ORDER BY rowid ASC")
        .fetch_all(pool)
        .await?;
    Ok(rows.into_iter().map(|(kid,)| kid).collect())
}
