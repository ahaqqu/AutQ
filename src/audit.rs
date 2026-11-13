//! Append-only audit log (§4.9 item 5).
//!
//! Every login, token issuance, client change, failed validation, and service
//! lifecycle event lands here. `subject_tag` is a truncated HMAC of `sub` so
//! records correlate subjects without storing raw identifiers. Rows are only
//! ever inserted — retention ≥ 1 year (§4.12).

use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;
use time::OffsetDateTime;

use crate::state::AppState;

pub const ACTOR_SYSTEM: &str = "system";
pub const ACTOR_USER: &str = "user";
pub const RESULT_OK: &str = "ok";
pub const RESULT_DENIED: &str = "denied";
pub const RESULT_ERROR: &str = "error";

pub struct AuditEvent<'a> {
    pub actor: &'a str,
    pub action: &'a str,
    pub client_id: Option<&'a str>,
    /// Raw subject; stored only as a truncated HMAC tag.
    pub subject: Option<&'a str>,
    pub ip: Option<&'a str>,
    pub result: &'a str,
    pub detail: Option<Value>,
}

/// `subject_tag` = first 16 hex chars of HMAC-SHA256(key, subject).
#[allow(clippy::expect_used)] // new_from_slice accepts any length; a 32-byte key is always valid
pub fn subject_tag(key: &[u8; 32], subject: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("valid hmac key length");
    mac.update(subject.as_bytes());
    let digest = mac.finalize().into_bytes();
    digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()[..16]
        .to_owned()
}

fn now_iso8601() -> String {
    OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

/// Append one audit row. Audit failures are logged loudly but never abort the
/// request path — a broken audit write must still leave the structured-log
/// trace behind (§4.9 items 5 and 9).
pub async fn record(state: &AppState, event: AuditEvent<'_>) {
    let subject_tag = event
        .subject
        .map(|s| subject_tag(&state.config.audit_hmac_key, s));
    let detail = event.detail.as_ref().map(|v| v.to_string());
    let ts = now_iso8601();
    let result = sqlx::query(
        "INSERT INTO audit_log (ts, actor, action, client_id, subject_tag, ip, result, detail) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&ts)
    .bind(event.actor)
    .bind(event.action)
    .bind(event.client_id)
    .bind(subject_tag)
    .bind(event.ip)
    .bind(event.result)
    .bind(detail)
    .execute(&state.pool)
    .await;

    if let Err(err) = result {
        tracing::error!(action = event.action, error = %err, "AUDIT WRITE FAILED");
    }
}

/// Test/ops helper: read recent audit rows (ordered oldest-first).
pub async fn recent(state: &AppState, limit: i64) -> Result<Vec<AuditRow>, crate::error::AppError> {
    let rows = sqlx::query_as(
        "SELECT ts, actor, action, client_id, subject_tag, ip, result, detail \
         FROM audit_log ORDER BY id DESC LIMIT ?",
    )
    .bind(limit)
    .fetch_all(&state.pool)
    .await?;
    Ok(rows)
}

#[derive(Debug, sqlx::FromRow)]
pub struct AuditRow {
    pub ts: String,
    pub actor: String,
    pub action: String,
    pub client_id: Option<String>,
    pub subject_tag: Option<String>,
    pub ip: Option<String>,
    pub result: String,
    pub detail: Option<String>,
}
