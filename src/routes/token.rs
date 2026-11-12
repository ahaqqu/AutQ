//! `POST /token` dispatcher (§4.3/§4.7): `authorization_code` (the RP login
//! grant, `token_authcode`) and `client_credentials` (the m2m grant, A6).
//! Audit on every outcome (§4.9 item 5).

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;

use crate::audit::{record, AuditEvent, ACTOR_SYSTEM, RESULT_DENIED, RESULT_OK};
use crate::oidc::client_auth;
use crate::oidc::token;
use crate::routes::token_authcode;
use crate::state::AppState;
use crate::store;

pub async fn token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let form = parse_form(&body);
    match form.get("grant_type").map(String::as_str) {
        Some("authorization_code") => token_authcode::grant(state, &headers, form).await,
        Some("client_credentials") => client_credentials_grant(state, &headers, form).await,
        _ => token_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "grant_type must be authorization_code or client_credentials",
        ),
    }
}

/// m2m: `client_credentials` (§4.7). `private_key_jwt` preferred, Basic
/// fallback; audience-scoped ≤ 15 min access tokens, audited. No refresh
/// tokens (§4.11 non-goals) — the caller caches until near-expiry.
async fn client_credentials_grant(
    state: Arc<AppState>,
    headers: &HeaderMap,
    form: HashMap<String, String>,
) -> Response {
    let deny =
        |code: &str, description: &str| token_error(StatusCode::BAD_REQUEST, code, description);

    let credential = match client_auth::extract(
        headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok()),
        &form,
    ) {
        Ok(Some(credential)) => credential,
        Ok(None) => return deny("invalid_client", "client authentication required"),
        Err(err) => return deny("invalid_request", &err.to_string()),
    };

    // Lookup hint: explicit client_id or the (unverified) assertion iss —
    // the hint only selects the row; the credential verify is what decides.
    let hint = form
        .get("client_id")
        .cloned()
        .or_else(|| credential.client_id_hint());
    let Some(hint) = hint else {
        return deny("invalid_client", "client identification missing");
    };
    let Some(client) = store::clients::find(&state.pool, &hint)
        .await
        .ok()
        .flatten()
    else {
        return deny_m2m_client(&state, Some(&hint), "unknown_client").await;
    };
    if client.revoked || !client.is_service() {
        return deny_m2m_client(&state, Some(&hint), "not_a_service_client").await;
    }
    if let Err(_err) = client_auth::authenticate(
        &client,
        form.get("client_id").map(String::as_str),
        Some(credential),
        &state.config.public_url,
    ) {
        return deny_m2m_client(&state, Some(client.client_id.as_str()), "auth_failed").await;
    }

    // Audience scoping (§4.4): requested ∩ registered; with no request and
    // exactly one registered audience, that one is used — otherwise the
    // caller must be explicit. Unregistered targets are invalid_target.
    let requested = form.get("audience").cloned().unwrap_or_default();
    let auds = resolve_audiences(&client, &requested);
    let Some(auds) = auds else {
        record(
            &state,
            AuditEvent {
                actor: ACTOR_SYSTEM,
                action: "token.m2m",
                client_id: Some(client.client_id.as_str()),
                subject: None,
                ip: None,
                result: RESULT_DENIED,
                detail: Some(serde_json::json!({ "reason": "invalid_target" })),
            },
        )
        .await;
        return deny(
            "invalid_target",
            "audience is not registered for this client",
        );
    };

    // Scopes: requested ∩ registered (space-delimited for service clients).
    let requested_scope = form.get("scope").cloned().unwrap_or_default();
    let scope = requested_scope
        .split_whitespace()
        .filter(|s| client.scopes.iter().any(|allowed| allowed == s))
        .collect::<Vec<_>>()
        .join(" ");

    let Some(key) = state.config.keyring.signing() else {
        return token_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "signing keys unavailable",
        );
    };
    let (access_token, expires_in) = match token::mint_access_token(
        key,
        &state.config.public_url,
        &client.client_id,
        &auds,
        &scope,
        state.config.m2m_token_ttl_secs,
    ) {
        Ok(issued) => issued,
        Err(err) => {
            tracing::error!(error = %err, "m2m token mint failed");
            return token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "token issuance failed",
            );
        }
    };

    record(
        &state,
        AuditEvent {
            actor: ACTOR_SYSTEM,
            action: "token.m2m",
            client_id: Some(client.client_id.as_str()),
            subject: Some(client.client_id.as_str()),
            ip: None,
            result: RESULT_OK,
            detail: Some(serde_json::json!({
                "aud": auds,
                "scope": scope,
                "ttl": expires_in,
                "auth": "client_credentials",
            })),
        },
    )
    .await;

    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": expires_in,
            "scope": scope,
        })),
    )
        .into_response()
}

/// Deny with audit (§4.9 item 5: failed validations are audited).
async fn deny_m2m_client(
    state: &Arc<AppState>,
    client_hint: Option<&str>,
    reason: &str,
) -> Response {
    record(
        state,
        AuditEvent {
            actor: ACTOR_SYSTEM,
            action: "token.m2m",
            client_id: client_hint,
            subject: None,
            ip: None,
            result: RESULT_DENIED,
            detail: Some(serde_json::json!({ "reason": reason })),
        },
    )
    .await;
    token_error(
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "client authentication failed",
    )
}

fn resolve_audiences(client: &store::clients::Client, requested: &str) -> Option<Vec<String>> {
    let requested: Vec<String> = requested.split_whitespace().map(str::to_owned).collect();
    if requested.is_empty() {
        if client.audiences.len() == 1 {
            return Some(client.audiences.clone());
        }
        return None;
    }
    if requested.iter().all(|aud| client.audiences.contains(aud)) {
        return Some(requested);
    }
    None
}

pub(crate) fn token_error(status: StatusCode, code: &str, description: &str) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({ "error": code, "error_description": description })),
    )
        .into_response()
}

/// Minimal urlencoded form parser (tolerates a missing Content-Type).
pub(crate) fn parse_form(body: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in body.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode(k), percent_decode(v));
    }
    map
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok();
                if let Some(byte) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    out.push(byte);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
