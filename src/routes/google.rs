//! Google upstream sign-in routes (A2, §4.2):
//! - `GET /login/google`         — start the OAuth round-trip
//! - `GET /login/google/callback` — validate + exchange + establish session
//!
//! Thin handlers only: the callback validation machine (`process_callback`)
//! lives in `src/google.rs` beside the rest of the upstream leg.
//!
//! Protocol invariants honored by that machine: `state` bound to *our*
//! session and verified at callback (T2/§4.9.14); `nonce` minted, stored, and
//! checked on the ID token (§4.9.10); PKCE S256 on the upstream leg;
//! unverified Google email ⇒ fail closed, no account (T14/§4.9.1); session
//! identifier rotated at login (§4.9.12).

use std::sync::Arc;

use axum::extract::{Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use openidconnect::core::{CoreAuthPrompt, CoreAuthenticationFlow};
use openidconnect::{CsrfToken, Nonce, PkceCodeChallenge};
use serde::Deserialize;
use tower_sessions::Session;

use crate::audit::{record, AuditEvent, ACTOR_SYSTEM, RESULT_DENIED, RESULT_ERROR};
use crate::google::{self, process_callback, CallbackError, CallbackQuery};
use crate::i18n::Lang;
use crate::routes::login;
use crate::session_keys as sk;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct StartQuery {
    pub lang: Option<String>,
    #[serde(rename = "continue")]
    pub continue_to: Option<String>,
    /// Upstream prompt hint (§4.2): only `select_account` is whitelisted —
    /// the account chooser that makes Google account switching possible.
    /// Any other value is ignored (this is a UX hint, not a security
    /// boundary); `/authorize` is the endpoint that rejects non-whitelisted
    /// prompts with `invalid_request`.
    pub prompt: Option<String>,
}

/// `GET /login/google` — stash PKCE/nonce/state in the session, redirect to
/// Google's authorization endpoint.
pub async fn start(
    State(state): State<Arc<AppState>>,
    session: Session,
    Query(query): Query<StartQuery>,
) -> Response {
    let lang = Lang::resolve(query.lang.as_deref(), None);
    if !google::configured(&state) {
        return login::login_redirect(lang, "&notice=disabled").into_response();
    }
    let metadata = match google::provider_metadata(&state).await {
        Ok(metadata) => metadata,
        Err(err) => {
            tracing::error!(error = %err, "google discovery failed at sign-in start");
            return login::login_redirect(lang, "&notice=upstream").into_response();
        }
    };
    let client = match google::client_for(&state, metadata) {
        Ok(client) => client,
        Err(err) => {
            tracing::error!(error = %err, "google client build failed");
            return login::login_redirect(lang, "&notice=disabled").into_response();
        }
    };

    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let csrf = CsrfToken::new_random();
    let nonce = Nonce::new_random();
    let continue_to = login::safe_continue(query.continue_to.as_deref());

    let stash = async {
        session
            .insert(sk::OAUTH_CSRF, csrf.secret().to_owned())
            .await?;
        session
            .insert(sk::OAUTH_NONCE, nonce.secret().to_owned())
            .await?;
        session
            .insert(sk::OAUTH_VERIFIER, verifier.secret().to_owned())
            .await?;
        session
            .insert(sk::OAUTH_CONTINUE, continue_to.clone())
            .await?;
        session
            .insert(sk::OAUTH_LANG, lang.code().to_owned())
            .await?;
        Ok::<(), tower_sessions::session::Error>(())
    };
    if let Err(err) = stash.await {
        tracing::error!(error = %err, "cannot persist sign-in state in session");
        return login::login_redirect(lang, "&notice=upstream").into_response();
    }

    let request = client
        .authorize_url(CoreAuthenticationFlow::AuthorizationCode, || csrf, || nonce)
        .add_scopes(google::scopes())
        .set_pkce_challenge(challenge);
    // `prompt=select_account` (§4.2): ask Google for its account chooser so an
    // already signed-in browser can pick a different upstream identity. The
    // state/nonce/PKCE round-trip is unchanged — the prompt only shapes the
    // upstream UI.
    let request = if query.prompt.as_deref() == Some("select_account") {
        request.add_prompt(CoreAuthPrompt::SelectAccount)
    } else {
        request
    };
    let (authorize_url, _, _) = request.url();

    Redirect::to(authorize_url.as_str()).into_response()
}

/// `GET /login/google/callback` — the OAuth return leg.
pub async fn callback(
    State(state): State<Arc<AppState>>,
    session: Session,
    Query(query): Query<CallbackQuery>,
) -> Response {
    // The UI language the user chose at `start` rides in the OAuth stash:
    // Google's return redirect carries no `?lang=`, so this is the only
    // carrier for matching notice redirects.
    let lang: Lang = session
        .get::<String>(sk::OAUTH_LANG)
        .await
        .ok()
        .flatten()
        .and_then(|code| Lang::parse(&code))
        .unwrap_or(Lang::En);
    match process_callback(&state, &session, &query).await {
        Ok(continue_to) => Redirect::to(continue_to.as_str()).into_response(),
        Err(CallbackError::Csrf) => {
            record(
                &state,
                AuditEvent {
                    actor: ACTOR_SYSTEM,
                    action: "login.google",
                    client_id: None,
                    subject: None,
                    ip: None,
                    result: RESULT_DENIED,
                    detail: Some(serde_json::json!({ "reason": "state_mismatch" })),
                },
            )
            .await;
            login::login_redirect(lang, "&notice=csrf").into_response()
        }
        Err(CallbackError::UnverifiedEmail(subject)) => {
            record(
                &state,
                AuditEvent {
                    actor: ACTOR_SYSTEM,
                    action: "login.google",
                    client_id: None,
                    subject: Some(subject.as_str()),
                    ip: None,
                    result: RESULT_DENIED,
                    detail: Some(serde_json::json!({ "reason": "email_unverified" })),
                },
            )
            .await;
            login::login_redirect(lang, "&notice=unverified").into_response()
        }
        Err(CallbackError::Upstream(message)) => {
            tracing::error!(error = %message, "google callback failed");
            record(
                &state,
                AuditEvent {
                    actor: ACTOR_SYSTEM,
                    action: "login.google",
                    client_id: None,
                    subject: None,
                    ip: None,
                    result: RESULT_ERROR,
                    detail: Some(serde_json::json!({ "reason": "upstream_error" })),
                },
            )
            .await;
            login::login_redirect(lang, "&notice=upstream").into_response()
        }
    }
}
