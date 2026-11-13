//! Sealed admin surface (§4.6): client registration, listing, revocation,
//! and the per-app grant kill switch.
//!
//! Sealing discipline (DokumenQ `/v1/internal/admin/*` pattern):
//! - disabled entirely unless `AUTQ_ADMIN_TOKEN_FILE` is configured (fail
//!   closed: unconfigured = shut);
//! - bearer-token auth with constant-time comparison (§2.3-style high-
//!   entropy tokens, hash-at-rest elsewhere);
//! - loopback peer check when the socket peer is known (behind nginx on the
//!   VPS the peer is nginx itself on 127.0.0.1);
//! - every accepted operation audited (§4.9 item 5: client changes).
//!
//! This path is additionally excluded from public exposure by the nginx site
//! (A7): it is never proxied publicly.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde::Deserialize;

use crate::audit::{record, AuditEvent, ACTOR_SYSTEM, RESULT_DENIED, RESULT_OK};
use crate::state::AppState;
use crate::store;
use crate::util::ct_eq;

/// Guard: shut when unconfigured; constant-time token compare; loopback peer
/// check when the socket peer is known (behind nginx on the VPS the peer is
/// nginx itself on 127.0.0.1 — a non-loopback peer is reaching the sealed
/// path directly); and the call must not carry forwarded-client headers.
/// Returns the response to send when denied (None = allowed).
async fn guard(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<ConnectInfo<SocketAddr>>,
) -> Option<Response> {
    let Some(expected) = state.config.admin_token.as_ref() else {
        // Unconfigured = shut; do not even reveal that a surface exists.
        return Some(
            (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({
                    "error": "not_found"
                })),
            )
                .into_response(),
        );
    };
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if provided.is_empty() || !ct_eq(expected.as_bytes(), provided.as_bytes()) {
        denied_audit(state, "admin.access", "bad_token").await;
        return Some(
            (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "unauthorized" })),
            )
                .into_response(),
        );
    }
    // The socket peer must be loopback. ConnectInfo is absent for in-process
    // oneshot calls (tests), which are loopback by construction.
    if let Some(ConnectInfo(addr)) = peer {
        if !addr.ip().is_loopback() {
            denied_audit(state, "admin.access", "not_loopback").await;
            return Some(forbidden().into_response());
        }
    }
    // Forwarded-client headers mean a proxy relayed this call with client
    // context — admin traffic is never proxied with it (inner layer check;
    // nginx allow/deny is the outer one).
    if headers.get("x-forwarded-for").is_some() || headers.get("x-real-ip").is_some() {
        denied_audit(state, "admin.access", "forwarded_ip").await;
        return Some(forbidden().into_response());
    }
    None
}

fn forbidden() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({ "error": "forbidden", "reason": "not_loopback" })),
    )
        .into_response()
}

/// The admin peer extractor: ConnectInfo rides in request extensions
/// (`into_make_service_with_connect_info` in production); absent → None.
type PeerInfo = Option<Extension<ConnectInfo<SocketAddr>>>;

#[derive(Deserialize)]
pub struct RegisterClient {
    pub client_id: String,
    pub kind: String,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub audiences: Vec<String>,
    #[serde(default = "default_true")]
    pub skip_consent: bool,
    #[serde(default = "default_true")]
    pub pkce_required: bool,
    /// Public JWK (serialized) for private_key_jwt service clients (A6, D14).
    #[serde(default)]
    pub public_jwk: Option<serde_json::Value>,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
pub struct SetGrant {
    pub subject: String,
    pub client_id: String,
    pub status: String, // "allow" | "denied"
}

#[derive(Deserialize)]
pub struct RevokeClient {
    pub client_id: String,
}

#[derive(Deserialize)]
pub struct PurgeSubject {
    /// The raw Google subject — provided by the operator at purge time,
    /// stored only as a hash (tombstone) and as an audit subject_tag.
    pub google_subject: String,
    /// Operator confirmation: must equal the subject's canonical sub
    /// (two-key confirmation against fat-finger purges).
    pub confirm_sub: String,
}

fn admin_error(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({ "error": message }))).into_response()
}

pub async fn register_client(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    peer: PeerInfo,
    Json(body): Json<RegisterClient>,
) -> Response {
    if let Some(deny) = guard(&state, &headers, peer.map(|ext| ext.0)).await {
        return deny;
    }
    let Some(kind) = store::clients::Kind::parse(&body.kind) else {
        return admin_error(StatusCode::BAD_REQUEST, "kind must be rp|service");
    };
    if body.client_id.len() < 3
        || !body
            .client_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return admin_error(
            StatusCode::BAD_REQUEST,
            "client_id must be [A-Za-z0-9_-]{3,}",
        );
    }
    if kind == store::clients::Kind::Rp {
        if body.redirect_uris.is_empty() {
            return admin_error(StatusCode::BAD_REQUEST, "rp clients require redirect_uris");
        }
        if !body.audiences.is_empty() {
            return admin_error(StatusCode::BAD_REQUEST, "rp clients take no audiences");
        }
    }
    // Registration-time boundary validation (repo rule 6): every external
    // input is checked before it can reach the store.
    if let Err(message) = super::admin_validate::redirect_uris(&body.redirect_uris) {
        return admin_error(StatusCode::BAD_REQUEST, &message);
    }
    if let Some(jwk) = &body.public_jwk {
        if let Err(message) = super::admin_validate::public_jwk(jwk) {
            return admin_error(StatusCode::BAD_REQUEST, &message);
        }
    }
    if store::clients::find(&state.pool, &body.client_id)
        .await
        .ok()
        .flatten()
        .is_some()
    {
        return admin_error(StatusCode::CONFLICT, "client_id already registered");
    }

    // Service clients get a generated 256-bit secret: shown ONCE, stored hashed.
    let mut plaintext_secret: Option<String> = None;
    let secret_hash = if kind == store::clients::Kind::Service {
        let (secret, hash) = store::clients::generate_secret();
        plaintext_secret = Some(secret);
        Some(hash)
    } else {
        None
    };

    let new_client = store::clients::NewClient {
        client_id: body.client_id.clone(),
        kind: kind.clone(),
        redirect_uris: body.redirect_uris.clone(),
        scopes: if body.scopes.is_empty() {
            vec!["openid".into(), "email".into(), "profile".into()]
        } else {
            body.scopes.clone()
        },
        audiences: body.audiences.clone(),
        secret_hash,
        public_jwk: body.public_jwk.as_ref().map(|j| j.to_string()),
        skip_consent: body.skip_consent,
        pkce_required: body.pkce_required,
    };
    if let Err(err) = store::clients::insert(&state.pool, &new_client).await {
        tracing::error!(error = %err, "client registration failed");
        return admin_error(StatusCode::INTERNAL_SERVER_ERROR, "registration failed");
    }

    record(
        &state,
        AuditEvent {
            actor: ACTOR_SYSTEM,
            action: "admin.client.register",
            client_id: Some(body.client_id.as_str()),
            subject: None,
            ip: None,
            result: RESULT_OK,
            detail: Some(serde_json::json!({ "kind": kind.as_str() })),
        },
    )
    .await;

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "client_id": body.client_id,
            "kind": kind.as_str(),
            // The only time the secret is ever visible.
            "client_secret": plaintext_secret,
        })),
    )
        .into_response()
}

pub async fn list_clients(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    peer: PeerInfo,
) -> Response {
    if let Some(deny) = guard(&state, &headers, peer.map(|ext| ext.0)).await {
        return deny;
    }
    match store::clients::list(&state.pool).await {
        Ok(rows) => (StatusCode::OK, Json(serde_json::json!({ "clients": rows }))).into_response(),
        Err(err) => {
            tracing::error!(error = %err, "client listing failed");
            admin_error(StatusCode::INTERNAL_SERVER_ERROR, "listing failed")
        }
    }
}

pub async fn revoke_client(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    peer: PeerInfo,
    Json(body): Json<RevokeClient>,
) -> Response {
    if let Some(deny) = guard(&state, &headers, peer.map(|ext| ext.0)).await {
        return deny;
    }
    match store::clients::revoke(&state.pool, &body.client_id).await {
        Ok(true) => {
            record(
                &state,
                AuditEvent {
                    actor: ACTOR_SYSTEM,
                    action: "admin.client.revoke",
                    client_id: Some(body.client_id.as_str()),
                    subject: None,
                    ip: None,
                    result: RESULT_OK,
                    detail: None,
                },
            )
            .await;
            (
                StatusCode::OK,
                Json(serde_json::json!({ "revoked": body.client_id })),
            )
                .into_response()
        }
        Ok(false) => admin_error(StatusCode::NOT_FOUND, "client unknown or already revoked"),
        Err(err) => {
            tracing::error!(error = %err, "revocation failed");
            admin_error(StatusCode::INTERNAL_SERVER_ERROR, "revocation failed")
        }
    }
}

pub async fn set_grant(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    peer: PeerInfo,
    Json(body): Json<SetGrant>,
) -> Response {
    if let Some(deny) = guard(&state, &headers, peer.map(|ext| ext.0)).await {
        return deny;
    }
    if body.status != "allow" && body.status != "denied" {
        return admin_error(StatusCode::BAD_REQUEST, "status must be allow|denied");
    }
    if let Err(err) =
        store::grants::set(&state.pool, &body.subject, &body.client_id, &body.status).await
    {
        tracing::error!(error = %err, "grant update failed");
        return admin_error(StatusCode::INTERNAL_SERVER_ERROR, "grant update failed");
    }
    record(
        &state,
        AuditEvent {
            actor: ACTOR_SYSTEM,
            action: "admin.grant.set",
            client_id: Some(body.client_id.as_str()),
            subject: Some(body.subject.as_str()),
            ip: None,
            result: RESULT_OK,
            detail: Some(serde_json::json!({ "status": body.status })),
        },
    )
    .await;
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "subject": body.subject,
            "client_id": body.client_id,
            "status": body.status,
        })),
    )
        .into_response()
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

/// Audit a denied admin attempt (§4.9 item 5: failed validations are logged).
async fn denied_audit(state: &AppState, action: &str, reason: &str) {
    record(
        state,
        AuditEvent {
            actor: ACTOR_SYSTEM,
            action,
            client_id: None,
            subject: None,
            ip: None,
            result: RESULT_DENIED,
            detail: Some(serde_json::json!({ "reason": reason })),
        },
    )
    .await;
}
