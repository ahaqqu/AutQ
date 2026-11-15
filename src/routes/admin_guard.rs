//! Sealing discipline for `/internal/admin/*` (§4.6, DokumenQ pattern):
//! - disabled entirely unless `AUTQ_ADMIN_TOKEN_FILE` is configured (fail
//!   closed: unconfigured = shut);
//! - bearer-token auth with constant-time comparison (§2.3-style high-
//!   entropy tokens, hash-at-rest elsewhere);
//! - loopback peer check when the socket peer is known (behind nginx on the
//!   VPS the peer is nginx itself on 127.0.0.1);
//! - forwarded-client headers are an additional rejection — admin traffic
//!   is never proxied with client context;
//! - every denied attempt audited (§4.9 item 5).
//!
//! This path is additionally excluded from public exposure by the nginx site
//! (A7): it is never proxied publicly.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;

use crate::audit::{record, AuditEvent, ACTOR_SYSTEM, RESULT_DENIED};
use crate::state::AppState;
use crate::util::ct_eq;

/// The seal as middleware (audit 2026-11-15 #5): runs ahead of any handler
/// extractor, so a fallible `Json` rejection (415/400/422 naming the request
/// schema) can neither leak the sealed surface nor skip the denial audit.
/// The five `/internal/admin/*` routes are assembled in a sub-router layered
/// with this; handlers keep their extractors but only ever execute for
/// guard-cleared requests.
pub(super) async fn seal(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    // ConnectInfo rides in request extensions (`into_make_service_with_
    // connect_info` in production); absent for in-process calls (tests),
    // which are loopback by construction.
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().cloned();
    if let Some(deny) = guard(&state, req.headers(), peer).await {
        return deny;
    }
    next.run(req).await
}

/// Guard: shut when unconfigured; constant-time token compare; loopback peer
/// check when the socket peer is known (behind nginx on the VPS the peer is
/// nginx itself on 127.0.0.1 — a non-loopback peer is reaching the sealed
/// path directly); and the call must not carry forwarded-client headers.
/// Returns the response to send when denied (None = allowed).
pub(super) async fn guard(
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

/// Audit a denied admin attempt (§4.9 item 5: failed validations are logged).
pub(super) async fn denied_audit(state: &AppState, action: &str, reason: &str) {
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
