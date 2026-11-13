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
pub async fn current_user_id(session: &Session, state: &AppState) -> Option<i64> {
    let created_at: Option<i64> = session.get(sk::CREATED_AT).await.ok().flatten();
    let user_id: Option<i64> = session.get(sk::USER_ID).await.ok().flatten();
    let user_id = user_id?;

    if let Some(created_ms) = created_at {
        let now_ms = now_ms();
        let absolute_ms = state.config.session_ttl_absolute_secs.saturating_mul(1000);
        if now_ms.saturating_sub(created_ms as u64) > absolute_ms {
            // Absolute cap reached: destroy regardless of recent activity.
            tracing::info!(user_id, "session expired by absolute lifetime cap");
            let _ = session.delete().await;
            return None;
        }
    }
    // Sliding refresh: touching `last_seen` makes the session modified, so the
    // layer re-saves it with a fresh inactivity window.
    let _ = session.insert(sk::LAST_SEEN, now_ms()).await;
    Some(user_id)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub async fn home(
    State(state): State<Arc<AppState>>,
    session: Session,
    Query(query): Query<LangQuery>,
    headers: axum::http::HeaderMap,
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
            let body = format!(
                "<h1>{title}</h1>\n<p>{intro}</p>\n\
                 <p>{as_label} <strong>{email}</strong></p>\n\
                 <form class=\"buttonlike\" method=\"post\" action=\"/logout?lang={code}\">\
                 <button type=\"submit\">{sign_out}</button></form>",
                title = pages::escape(strings.home_title),
                intro = pages::escape(strings.home_intro),
                as_label = pages::escape(strings.home_signed_in_as),
                email = pages::escape(&email),
                code = lang.code(),
                sign_out = pages::escape(strings.home_sign_out),
            );
            pages::html_response(pages::document(lang, strings.home_title, &body))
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
        let subject = user_id.to_string();
        record(
            &state,
            AuditEvent {
                actor: ACTOR_USER,
                action: "logout",
                client_id: None,
                subject: Some(&subject),
                ip: None,
                result: RESULT_OK,
                detail: None,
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
