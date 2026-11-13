//! Identity purge (A10/§4.9 item 8, D12, §9.11): the deletion-cascade admin
//! op — purge the canonical identity, tombstone the Google-subject mapping,
//! two-key confirmation (google_subject + confirm_sub), audited with the
//! hashed subject_tag. Same sealing discipline as the rest of
//! `/internal/admin/*` (`admin_guard`).

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;

use super::admin::admin_error;
use super::admin_guard::{denied_audit, guard, PeerInfo};
use crate::audit::{record, AuditEvent, ACTOR_SYSTEM, RESULT_OK};
use crate::state::AppState;
use crate::store;

#[derive(Deserialize)]
pub struct PurgeSubject {
    /// The raw Google subject — provided by the operator at purge time,
    /// stored only as a hash (tombstone) and as an audit subject_tag.
    pub google_subject: String,
    /// Operator confirmation: must equal the subject's canonical sub
    /// (two-key confirmation against fat-finger purges).
    pub confirm_sub: String,
}

/// Deletion cascade (A10/§4.9 item 8): purge the canonical identity +
/// tombstone the mapping. Sealed admin op, two-key confirmation
/// (google_subject + confirm_sub), audited with the hashed subject_tag.
pub async fn purge_subject(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    peer: PeerInfo,
    Json(body): Json<PurgeSubject>,
) -> Response {
    if let Some(deny) = guard(&state, &headers, peer.map(|ext| ext.0)).await {
        return deny;
    }
    // Look up first to confirm the operator's sub matches (fail closed).
    // A DB error is a server failure, not "unknown subject": audited 500,
    // never a bare 404 that masks an outage as an empty registry.
    let canonical: Option<(String,)> =
        match sqlx::query_as("SELECT sub FROM users WHERE google_subject = ?")
            .bind(&body.google_subject)
            .fetch_optional(&state.pool)
            .await
        {
            Ok(row) => row,
            Err(err) => {
                tracing::error!(error = %err, "purge lookup failed");
                denied_audit(&state, "admin.purge", "purge_lookup_failed").await;
                return admin_error(StatusCode::INTERNAL_SERVER_ERROR, "purge lookup failed");
            }
        };
    let Some((canonical_sub,)) = canonical else {
        return admin_error(StatusCode::NOT_FOUND, "subject not found");
    };
    if canonical_sub != body.confirm_sub {
        denied_audit(&state, "admin.purge", "confirm_sub_mismatch").await;
        return admin_error(
            StatusCode::BAD_REQUEST,
            "confirm_sub does not match the canonical sub",
        );
    }

    match store::deletions::purge_by_google_subject(&state.pool, &body.google_subject).await {
        Ok(Some(result)) => {
            // Audit with the subject_tag (truncated HMAC) — never raw subs.
            let tag = crate::audit::subject_tag(&state.config.audit_hmac_key, &result.sub);
            record(
                &state,
                AuditEvent {
                    actor: ACTOR_SYSTEM,
                    action: "admin.purge",
                    client_id: None,
                    subject: Some(&result.sub),
                    ip: None,
                    result: RESULT_OK,
                    detail: Some(serde_json::json!({
                        "subject_tag": tag,
                        "sessions_unbound": result.sessions_unbound,
                        "session_blobs_deleted": result.session_blobs_deleted,
                        "codes_invalidated": result.codes_invalidated,
                        "grants_purged": result.grants_purged,
                        "tombstoned": result.tombstoned,
                        "retention_days": store::deletions::TOMBSTONE_RETENTION_DAYS,
                    })),
                },
            )
            .await;
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "purged": true,
                    "sub": result.sub,
                    "sessions_unbound": result.sessions_unbound,
                    "codes_invalidated": result.codes_invalidated,
                    "grants_purged": result.grants_purged,
                    "tombstoned_until_days": store::deletions::TOMBSTONE_RETENTION_DAYS,
                })),
            )
                .into_response()
        }
        Ok(None) => admin_error(StatusCode::NOT_FOUND, "subject not found"),
        Err(err) => {
            tracing::error!(error = %err, "purge failed");
            denied_audit(&state, "admin.purge", "purge_failed").await;
            admin_error(StatusCode::INTERNAL_SERVER_ERROR, "purge failed")
        }
    }
}
