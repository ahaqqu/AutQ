//! Google upstream sign-in routes (A2, §4.2):
//! - `GET /login/google`         — start the OAuth round-trip
//! - `GET /login/google/callback` — validate + exchange + establish session
//!
//! Protocol invariants honored here: `state` bound to *our* session and
//! verified at callback (T2/§4.9.14); `nonce` minted, stored, and checked on
//! the ID token (§4.9.10); PKCE S256 on the upstream leg; unverified Google
//! email ⇒ fail closed, no account (T14/§4.9.1); session identifier rotated
//! at login (§4.9.12).

use std::sync::Arc;

use axum::extract::{Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use openidconnect::core::CoreAuthenticationFlow;
use openidconnect::{
    AuthorizationCode, CsrfToken, Nonce, PkceCodeChallenge, PkceCodeVerifier, TokenResponse,
};
use serde::Deserialize;
use tower_sessions::Session;

use crate::audit::{
    record, AuditEvent, ACTOR_SYSTEM, ACTOR_USER, RESULT_DENIED, RESULT_ERROR, RESULT_OK,
};
use crate::google;
use crate::i18n::Lang;
use crate::routes::login;
use crate::session_keys as sk;
use crate::state::AppState;
use crate::store;

#[derive(Debug, Deserialize)]
pub struct StartQuery {
    pub lang: Option<String>,
    #[serde(rename = "continue")]
    pub continue_to: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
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

    let (authorize_url, _, _) = client
        .authorize_url(CoreAuthenticationFlow::AuthorizationCode, || csrf, || nonce)
        .add_scopes(google::scopes())
        .set_pkce_challenge(challenge)
        .url();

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

enum CallbackError {
    Csrf,
    UnverifiedEmail(openidconnect::SubjectIdentifier),
    Upstream(String),
}

async fn process_callback(
    state: &AppState,
    session: &Session,
    query: &CallbackQuery,
) -> Result<String, CallbackError> {
    // User-cancelled upstream (error response from Google).
    if query.error.is_some() {
        return Err(CallbackError::Upstream(
            "upstream returned error".to_owned(),
        ));
    }
    let code = query
        .code
        .clone()
        .ok_or_else(|| CallbackError::Upstream("missing code".to_owned()))?;
    let returned_state = query.state.clone().ok_or(CallbackError::Csrf)?;

    let expected_csrf: String = session
        .get(sk::OAUTH_CSRF)
        .await
        .map_err(|err| CallbackError::Upstream(format!("session read failed: {err}")))?
        .ok_or(CallbackError::Csrf)?;
    // `state` is bound to this browser's session (T2): exact match, then burn it.
    if returned_state != expected_csrf {
        return Err(CallbackError::Csrf);
    }
    let _ = session.remove::<String>(sk::OAUTH_CSRF).await;

    let expected_nonce: String = session
        .get(sk::OAUTH_NONCE)
        .await
        .map_err(|err| CallbackError::Upstream(format!("session read failed: {err}")))?
        .ok_or(CallbackError::Csrf)?;
    let verifier: String = session
        .get(sk::OAUTH_VERIFIER)
        .await
        .map_err(|err| CallbackError::Upstream(format!("session read failed: {err}")))?
        .ok_or(CallbackError::Csrf)?;

    let metadata = google::provider_metadata(state)
        .await
        .map_err(|err| CallbackError::Upstream(err.to_string()))?;
    let client = google::client_for(state, metadata)
        .map_err(|err| CallbackError::Upstream(err.to_string()))?;

    let token = client
        .exchange_code(AuthorizationCode::new(code))
        .map_err(|err| CallbackError::Upstream(format!("token request build failed: {err}")))?
        .set_pkce_verifier(PkceCodeVerifier::new(verifier))
        .request_async(&state.http)
        .await
        .map_err(|err| CallbackError::Upstream(format!("token exchange failed: {err}")))?;

    let id_token = token
        .id_token()
        .ok_or_else(|| CallbackError::Upstream("no ID token in response".to_owned()))?;
    let claims = id_token
        .claims(
            &client.id_token_verifier(),
            &Nonce::new(expected_nonce.clone()),
        )
        .map_err(|err| CallbackError::Upstream(format!("ID token validation failed: {err}")))?;

    // Fail closed on unverified upstream email (T14).
    if !email_is_verified(claims) {
        return Err(CallbackError::UnverifiedEmail(claims.subject().clone()));
    }

    let identity = store::users::GoogleIdentity {
        subject: claims.subject().as_str().to_owned(),
        email: claims
            .email()
            .map(|e| String::from(e.clone()))
            .unwrap_or_default(),
        email_verified: true,
        name: claims
            .name()
            .and_then(|n| n.get(None))
            .map(|n| String::from(n.clone())),
        picture: claims
            .picture()
            .and_then(|p| p.get(None))
            .map(|p| p.to_string()),
    };
    let user = store::users::upsert_google_user(&state.pool, &identity)
        .await
        .map_err(|err| CallbackError::Upstream(format!("user upsert failed: {err}")))?;

    // Session identifier rotation at login (§4.9.12): a pre-auth session id
    // must never survive into the authenticated session.
    session
        .cycle_id()
        .await
        .map_err(|err| CallbackError::Upstream(format!("session rotation failed: {err}")))?;
    let continue_to: String = session
        .get(sk::OAUTH_CONTINUE)
        .await
        .map_err(|err| CallbackError::Upstream(format!("session read failed: {err}")))?
        .unwrap_or_else(|| "/".to_owned());

    let _ = session.remove::<String>(sk::OAUTH_NONCE).await;
    let _ = session.remove::<String>(sk::OAUTH_VERIFIER).await;
    let _ = session.remove::<String>(sk::OAUTH_CONTINUE).await;
    let _ = session.remove::<String>(sk::OAUTH_LANG).await;
    session
        .insert(sk::USER_ID, user.id)
        .await
        .map_err(|err| CallbackError::Upstream(format!("session write failed: {err}")))?;
    session
        .insert(sk::EMAIL, user.email.clone())
        .await
        .map_err(|err| CallbackError::Upstream(format!("session write failed: {err}")))?;
    session
        .insert(sk::CREATED_AT, crate::util::time::now_ms() as i64)
        .await
        .map_err(|err| CallbackError::Upstream(format!("session write failed: {err}")))?;

    // Persist the rotated session NOW: `cycle_id()` leaves `session.id()`
    // None until the layer's response-time save, which would silently skip
    // the bind below (owner rows never written — the deletion cascade would
    // have nothing to purge). The layer saves again on the response; the
    // second save updates the same record.
    session
        .save()
        .await
        .map_err(|err| CallbackError::Upstream(format!("session persist failed: {err}")))?;
    if let Some(session_id) = session.id() {
        store::sessions::bind(&state.pool, &session_id.to_string(), user.id)
            .await
            .map_err(|err| CallbackError::Upstream(format!("session binding failed: {err}")))?;
    }

    record(
        state,
        AuditEvent {
            actor: ACTOR_USER,
            action: "login.google",
            client_id: None,
            subject: Some(user.sub.as_str()),
            ip: None,
            result: RESULT_OK,
            detail: Some(serde_json::json!({
                "google_subject_tag": crate::audit::subject_tag(&state.config.audit_hmac_key, &identity.subject),
            })),
        },
    )
    .await;

    Ok(continue_to)
}

fn email_is_verified(claims: &openidconnect::core::CoreIdTokenClaims) -> bool {
    claims.email_verified() == Some(true)
}
