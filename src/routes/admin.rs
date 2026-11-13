//! Sealed admin surface (§4.6): client registration, listing, revocation,
//! and the per-app grant kill switch. The shared sealing discipline lives in
//! `admin_guard`; the identity-purge op in `admin_purge` (A10).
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

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;

use super::admin_guard::{guard, PeerInfo};
use crate::audit::{record, AuditEvent, ACTOR_SYSTEM, RESULT_OK};
use crate::state::AppState;
use crate::store;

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

pub(super) fn admin_error(status: StatusCode, message: &str) -> Response {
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
