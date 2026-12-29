//! `GET /` — minimal signed-in home: proves the SSO session exists; `POST
//! /logout` ends the AutQ SSO session (§4.5: this ends SSO for *new* logins;
//! each app's local session is its own — §9.10 default).

use std::sync::Arc;

use axum::extract::{Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;
use tower_sessions::Session;

use crate::audit::{record, AuditEvent, ACTOR_USER, RESULT_OK};
use crate::i18n::Lang;
use crate::routes::{login, pages};
use crate::session_keys as sk;
use crate::state::AppState;
use crate::store;

#[derive(Debug, Deserialize)]
pub struct LangQuery {
    pub lang: Option<String>,
}

/// Extract the authenticated user id from the session, enforcing the
/// absolute lifetime cap (§4.5). Returns `None` when unauthenticated.
///
/// Authentication is the `(USER_ID, CREATED_AT)` pair, written together at
/// login. A session that authenticates but lacks the creation marker
/// (pre-marker legacy row, tampering, restore skew) can never pass the cap
/// while the layer keeps sliding its inactivity window — so it is destroyed
/// fail-closed instead of honored (audit 2026-11-15 L6).
pub async fn current_user_id(session: &Session, state: &AppState) -> Option<i64> {
    let created_at: Option<i64> = session.get(sk::CREATED_AT).await.ok().flatten();
    let user_id: Option<i64> = session.get(sk::USER_ID).await.ok().flatten();
    let user_id = user_id?;
    let Some(created_ms) = created_at else {
        tracing::info!(
            user_id,
            "authenticated session without creation marker; destroyed"
        );
        let _ = session.delete().await;
        return None;
    };

    let now_ms = crate::util::time::now_ms();
    let absolute_ms = state.config.session_ttl_absolute_secs.saturating_mul(1000);
    if now_ms.saturating_sub(created_ms as u64) > absolute_ms {
        // Absolute cap reached: destroy regardless of recent activity.
        tracing::info!(user_id, "session expired by absolute lifetime cap");
        let _ = session.delete().await;
        return None;
    }
    // Sliding refresh: touching `last_seen` makes the session modified, so the
    // layer re-saves it with a fresh inactivity window.
    let _ = session
        .insert(sk::LAST_SEEN, crate::util::time::now_ms())
        .await;
    Some(user_id)
}

pub async fn home(
    State(state): State<Arc<AppState>>,
    session: Session,
    Query(query): Query<LangQuery>,
    headers: axum::http::HeaderMap,
    uri: axum::http::Uri,
) -> Response {
    let accept_language = headers
        .get(axum::http::header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok());
    let lang = Lang::resolve(query.lang.as_deref(), accept_language);
    let strings = lang.strings();

    match current_user_id(&session, &state).await {
        Some(user_id) => {
            let user = store::users::by_id(&state.pool, user_id)
                .await
                .ok()
                .flatten();
            let Some(user) = user else {
                // The identity was purged (A10 cascade) mid-session: destroy
                // the stale session and treat the browser as logged out —
                // never render from session-cached identity data (§4.9 item 8).
                let _ = session.delete().await;
                return Redirect::to(login::login_url(lang, "").as_str()).into_response();
            };
            let email = user.email;
            // Account switching (§4.2): start the Google round-trip with the
            // account chooser and land back on home. The AutQ session is only
            // replaced after Google succeeds (callback session rotation); a
            // cancelled chooser leaves this session untouched.
            let switch_url = format!(
                "/login/google?lang={}&continue={}&prompt=select_account",
                lang.code(),
                crate::util::percent_encode_component("/")
            );
            let body = format!(
                "<h1>{title}</h1>\n<p>{intro}</p>\n\
                 <p>{as_label} <strong>{email}</strong></p>\n\
                 <a class=\"button\" href=\"{switch_url}\">{switch_account}</a>\n\
                 <form class=\"buttonlike\" method=\"post\" action=\"/logout?lang={code}\">\
                 <button type=\"submit\">{sign_out}</button></form>",
                title = pages::escape(strings.home_title),
                intro = pages::escape(strings.home_intro),
                as_label = pages::escape(strings.home_signed_in_as),
                email = pages::escape(&email),
                // Attribute context: `&` separators must be entity-escaped.
                switch_url = pages::escape(&switch_url),
                switch_account = pages::escape(strings.home_switch_account),
                code = lang.code(),
                sign_out = pages::escape(strings.home_sign_out),
            );
            let current = uri
                .path_and_query()
                .map(|pq| pq.as_str().to_owned())
                .unwrap_or_else(|| "/".to_owned());
            pages::html_response(pages::document(lang, strings.home_title, &body, &current))
        }
        None => Redirect::to(login::login_url(lang, "").as_str()).into_response(),
    }
}

pub async fn logout(
    State(state): State<Arc<AppState>>,
    session: Session,
    Query(query): Query<LangQuery>,
) -> Response {
    let lang = Lang::resolve(query.lang.as_deref(), None);
    let user_id: Option<i64> = session.get(sk::USER_ID).await.ok().flatten();
    if let Some(user_id) = user_id {
        // Tag the canonical `sub` so the row correlates with the login and
        // purge rows (§4.9 item 5) — the numeric id is not the audit
        // subject anywhere else. The row may already be gone (A10 cascade
        // mid-session): audit the dangling logout without inventing a
        // subject for it (audit 2026-11-15 L8).
        let sub = store::users::by_id(&state.pool, user_id)
            .await
            .ok()
            .flatten()
            .map(|user| user.sub);
        record(
            &state,
            AuditEvent {
                actor: ACTOR_USER,
                action: "logout",
                client_id: None,
                subject: sub.as_deref(),
                ip: None,
                result: RESULT_OK,
                detail: sub
                    .is_none()
                    .then(|| serde_json::json!({ "reason": "identity_gone", "user_id": user_id })),
            },
        )
        .await;
    }
    if let Some(id) = session.id() {
        let _ = store::sessions::unbind(&state.pool, &id.to_string()).await;
    }
    // Destroy the SSO session entirely (fixation-safe: the id dies with it).
    let _ = session.delete().await;
    Redirect::to(login::login_url(lang, "&notice=signed_out").as_str()).into_response()
}
