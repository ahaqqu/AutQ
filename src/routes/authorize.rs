//! `GET /authorize` (§4.3): authorization-code flow, PKCE **required**
//! (S256 only, `plain` rejected), `nonce` required, `state` required and
//! echoed, exact redirect match, RFC 9207 `iss` in the response (§4.9
//! items 2/10, T2/T3).
//!
//! Unauthenticated users are sent to `/login?continue=…` carrying the request;
//! after login the flow re-enters here and completes with a code.
//! `prompt=select_account` bypasses any existing session the same way so the
//! browser re-picks a Google identity (account switching, §4.3); `prompt`
//! is stripped from the stored continue target, which makes the post-callback
//! re-entry complete once instead of looping. Unsupported prompt values are
//! rejected with the protocol `invalid_request` response. Errors before
//! client/redirect validation are direct 400s (never redirect
//! to an unvalidated URI); later errors redirect with `error=` (OAuth 2.0
//! §4.1.2.1).

use std::collections::HashMap;

use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use tower_sessions::Session;

use crate::audit::{record, AuditEvent, ACTOR_SYSTEM, RESULT_OK};
use crate::oidc::pkce;
use crate::routes::{home, login};
use crate::state::AppState;
use crate::store;
use crate::util::percent_encode_component;

pub async fn authorize(
    State(state): State<Arc<AppState>>,
    session: Session,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    // Pre-validation: client + redirect first.
    let Some(client_id) = params.get("client_id").cloned() else {
        return bad_request("missing client_id");
    };
    let Some(client) = store::clients::find(&state.pool, &client_id)
        .await
        .ok()
        .flatten()
    else {
        return bad_request("unknown client_id");
    };
    // Revoked and service clients are non-interactive: /authorize is not
    // theirs (fail closed, no oracle between "unknown" and "revoked").
    if client.revoked || client.is_service() {
        return bad_request("unknown client_id");
    }
    let Some(redirect_uri) = params.get("redirect_uri").cloned() else {
        return bad_request("missing redirect_uri");
    };
    if !store::clients::redirect_allowed(&client, &redirect_uri) {
        // Exact-match only (§4.9 item 2): prefixes/wildcards are open redirects.
        return bad_request("redirect_uri is not registered for this client");
    }

    let protocol_error = |code: &str, description: &str| -> Response {
        let sep = if redirect_uri.contains('?') { '&' } else { '?' };
        Redirect::to(
            format!(
                "{redirect_uri}{sep}error={code}&error_description={}",
                percent_encode_component(description)
            )
            .as_str(),
        )
        .into_response()
    };

    // Fail closed when no signing keys are configured (dev without keys).
    // Post-validation, so it redirects with `error=server_error` like every
    // other late failure (§4.1.2.1) — the RP learns of the failure and its
    // `state` is released (audit 2026-11-15 L9).
    if state.config.keyring.is_empty() {
        return protocol_error(
            "server_error",
            "signing keys are not configured on this instance",
        );
    }

    // Response type: authorization code only.
    if params.get("response_type").map(String::as_str) != Some("code") {
        return protocol_error("unsupported_response_type", "response_type must be code");
    }
    // `state`: required (first-party profile), echoed verbatim (T2/T3).
    let Some(rp_state) = params.get("state").cloned() else {
        return protocol_error("invalid_request", "state is required");
    };
    if rp_state.len() < 16 {
        return protocol_error("invalid_request", "state is too short");
    }
    // `nonce`: required, echoed into the ID token (§4.9 item 10, D6).
    let Some(nonce) = params.get("nonce").cloned() else {
        return protocol_error("invalid_request", "nonce is required");
    };
    // PKCE: S256 only (§4.9 item 2, T1).
    let Some(challenge) = params.get("code_challenge").cloned() else {
        return protocol_error("invalid_request", "code_challenge is required");
    };
    if params.get("code_challenge_method").map(String::as_str) != Some("S256") {
        return protocol_error("invalid_request", "code_challenge_method must be S256");
    }
    if !pkce::is_s256_challenge(&challenge) {
        return protocol_error(
            "invalid_request",
            "code_challenge is not a valid S256 challenge",
        );
    }
    // Scopes: issued = requested ∩ registered (§1: openid email profile).
    let requested_scope = params.get("scope").cloned().unwrap_or_default();
    let granted = store::clients::intersect_scopes(&client, &requested_scope);
    if !granted.iter().any(|s| s == "openid") {
        return protocol_error("invalid_scope", "openid scope is required");
    }

    // Prompt whitelist (§4.3 account switching). Only `select_account` is
    // accepted: it forces a fresh upstream account choice. Any other value is
    // a protocol violation → `invalid_request` via the validated redirect.
    // Checked after full request validation so a bypass only fires for
    // otherwise-valid flows (the post-callback re-entry must be able to
    // complete, or the redirect would be wasted).
    let prompt = params.get("prompt").map(String::as_str);
    if prompt.is_some_and(|value| !login::is_select_account(Some(value))) {
        return protocol_error(
            "invalid_request",
            "unsupported prompt value; only select_account is supported",
        );
    }
    let select_account = login::is_select_account(prompt);

    // Authentication gate: unauthenticated → /login with the request as the
    // continue target (the flow re-enters here after sign-in). With
    // `prompt=select_account` an existing session is bypassed the same way —
    // but NOT destroyed: the callback replaces it only after Google succeeds,
    // so a cancelled upstream choice leaves the current session intact. The
    // continue target has `prompt` stripped, so the post-callback re-entry
    // (no prompt) issues the code and stops — no redirect loop.
    let user_id = match home::current_user_id(&session, &state).await {
        Some(user_id) if !select_account => user_id,
        _ => {
            return Redirect::to(login_continue_target(&params, select_account).as_str())
                .into_response();
        }
    };
    let Some(user) = store::users::by_id(&state.pool, user_id)
        .await
        .ok()
        .flatten()
    else {
        // Session pointed at a purged identity (A10 cascade): reset + re-login.
        // (Unreachable with select_account=true — that bypass returned above.)
        let _ = session.delete().await;
        return Redirect::to(login_continue_target(&params, select_account).as_str())
            .into_response();
    };

    // Consent: first-party clients skip it (§1: skip_consent=true).
    if !client.skip_consent {
        return bad_request("consent flow is not part of the v1 profile");
    }

    // Per-app kill switch (§4.6): a `denied` row blocks this subject+client
    // pair without a code deploy. Absence = allowed (v1 default). A DB error
    // denies fail-closed too (§4.9 item 1) — audited under its own reason so
    // an outage is never mistaken for a policy decision (§4.9 item 5).
    let grant_denied_reason =
        match store::grants::authorize_allowed(&state.pool, &user.sub, &client.client_id).await {
            Ok(true) => None,
            Ok(false) => Some("app_grant_denied"),
            Err(err) => {
                tracing::error!(error = %err, "grant check failed; denying fail-closed");
                Some("grant_check_error")
            }
        };
    if let Some(reason) = grant_denied_reason {
        record(
            &state,
            AuditEvent {
                actor: ACTOR_SYSTEM,
                action: "authorize.grant",
                client_id: Some(client.client_id.as_str()),
                subject: Some(user.sub.as_str()),
                ip: None,
                result: crate::audit::RESULT_DENIED,
                detail: Some(serde_json::json!({ "reason": reason })),
            },
        )
        .await;
        return protocol_error("access_denied", "access to this app is not permitted");
    }

    // Issue the authorization code.
    let (raw_code, code_hash) = store::codes::generate();
    let now = crate::util::time::now_unix() as i64;
    // auth_time (OIDC Core §2): when the upstream authentication actually
    // happened — the SSO session's creation time, not the code-mint time.
    // Fall back to now when the session predates the marker.
    let auth_time: i64 = session
        .get::<i64>(crate::session_keys::CREATED_AT)
        .await
        .ok()
        .flatten()
        .map(|ms| ms.max(0) / 1000)
        .unwrap_or(now);
    let new_code = store::codes::NewAuthCode {
        code_hash,
        client_id: client.client_id.clone(),
        redirect_uri: redirect_uri.clone(),
        pkce_challenge: challenge,
        subject: user.sub.clone(),
        scope: granted.join(" "),
        nonce: Some(nonce),
        auth_time,
    };
    if let Err(err) = store::codes::insert(&state.pool, &new_code, now).await {
        tracing::error!(error = %err, "cannot persist authorization code");
        return protocol_error("server_error", "internal error");
    }

    record(
        &state,
        AuditEvent {
            actor: ACTOR_SYSTEM,
            action: "authorize.grant",
            client_id: Some(client.client_id.as_str()),
            subject: Some(user.sub.as_str()),
            ip: None,
            result: RESULT_OK,
            detail: Some(serde_json::json!({ "scope": new_code.scope })),
        },
    )
    .await;

    // RFC 9207 `iss` (T3): the RP pins the issuer during the overlap window.
    let sep = if redirect_uri.contains('?') { '&' } else { '?' };
    Redirect::to(
        format!(
            "{redirect_uri}{sep}code={}&state={}&iss={}",
            percent_encode_component(&raw_code),
            percent_encode_component(&rp_state),
            percent_encode_component(&state.config.public_url),
        )
        .as_str(),
    )
    .into_response()
}

/// `/login?continue=…` with the authorize request embedded for the post-login
/// re-entry. The query is rebuilt from the *decoded* parameters — re-encoded
/// through the one canonical encoder — with `prompt` removed. Stripping
/// `prompt` is the loop guard: the re-entry after the Google callback carries
/// no prompt, issues the code, and stops. When the login leg itself should
/// reach the account chooser, `prompt=select_account` rides on the /login URL.
fn login_continue_target(params: &HashMap<String, String>, select_account: bool) -> String {
    let mut pairs: Vec<String> = params
        .iter()
        .filter(|(key, _)| key.as_str() != "prompt")
        .map(|(key, value)| {
            format!(
                "{}={}",
                percent_encode_component(key),
                percent_encode_component(value)
            )
        })
        .collect();
    pairs.sort();
    let continue_path = if pairs.is_empty() {
        "/authorize".to_owned()
    } else {
        format!("/authorize?{}", pairs.join("&"))
    };
    let encoded = percent_encode_component(&continue_path);
    let prompt_extra = if select_account {
        format!("&prompt={}", login::SELECT_ACCOUNT)
    } else {
        String::new()
    };
    format!("/login?continue={encoded}{prompt_extra}")
}

fn bad_request(message: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        axum::Json(serde_json::json!({ "error": "invalid_request", "message": message })),
    )
        .into_response()
}
