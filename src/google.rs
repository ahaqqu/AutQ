//! Google upstream leg (§4.2): AutQ is *Google's* client via `openidconnect`.
//!
//! Provider metadata is discovered lazily once per process (Google's discovery
//! document is stable; a restart refreshes it). Nothing here trusts the token's
//! own headers — verification goes through the crate's JWKS-based verifier.
//! The callback validation machine (`process_callback`) lives here too, so
//! the whole upstream leg stays in one auditable place (audit 2026-11-15 L11);
//! `routes::google` keeps only the thin handlers.

use openidconnect::core::{CoreClient, CoreIdTokenClaims, CoreProviderMetadata};
use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, EndpointMaybeSet, EndpointNotSet, EndpointSet,
    IssuerUrl, Nonce, PkceCodeVerifier, RedirectUrl, Scope, TokenResponse,
};
use serde::Deserialize;
use tower_sessions::Session;

use crate::error::{AppError, AppResult};
use crate::session_keys as sk;
use crate::state::AppState;
use crate::store;

/// The concrete client type that results from discovery-derived endpoints:
/// the authorization URL is concretely set (`EndpointSet`), token/userinfo
/// come from discovery (`MaybeSet` — discovery makes them optional), the rest
/// stay unset. Naming it keeps handlers readable without exposing oauth2's
/// full typestate.
pub type GoogleClient = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

/// Discover (once) and return the upstream provider metadata.
pub async fn provider_metadata(state: &AppState) -> AppResult<&CoreProviderMetadata> {
    state
        .google_metadata
        .get_or_try_init(|| async {
            let issuer = IssuerUrl::new(state.config.google_issuer.clone())
                .map_err(|err| AppError::Config(format!("invalid AUTQ_GOOGLE_ISSUER: {err}")))?;
            CoreProviderMetadata::discover_async(issuer, &state.http)
                .await
                .map_err(|err| AppError::internal(format!("google discovery failed: {err}")))
        })
        .await
}

/// Build the OAuth client for one request/flow (pure computation over the
/// cached metadata; no network).
pub fn client_for(state: &AppState, metadata: &CoreProviderMetadata) -> AppResult<GoogleClient> {
    let client_id = ClientId::new(
        state
            .config
            .google_client_id
            .clone()
            .ok_or_else(|| AppError::Config("AUTQ_GOOGLE_CLIENT_ID unset".to_owned()))?,
    );
    let secret =
        ClientSecret::new(
            state.config.google_client_secret.clone().ok_or_else(|| {
                AppError::Config("AUTQ_GOOGLE_CLIENT_SECRET_FILE unset".to_owned())
            })?,
        );
    let redirect = RedirectUrl::new(format!("{}/login/google/callback", state.config.public_url))
        .map_err(|err| AppError::Config(format!("public_url invalid: {err}")))?;
    Ok(
        CoreClient::from_provider_metadata(metadata.clone(), client_id, Some(secret))
            .set_redirect_uri(redirect),
    )
}

/// Scopes requested from Google: identity only. The `openid` scope is added
/// automatically by the openidconnect client (§1: `openid email profile`).
pub fn scopes() -> Vec<Scope> {
    ["email", "profile"]
        .into_iter()
        .map(|s| Scope::new(s.to_owned()))
        .collect()
}

/// Is Google sign-in configured at all? (Dev may run without it.)
pub fn configured(state: &AppState) -> bool {
    state.config.google_client_id.is_some() && state.config.google_client_secret.is_some()
}

/// Query parameters the upstream returns on the callback redirect.
#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

/// Why the upstream round-trip failed. The handler maps each variant to its
/// notice redirect and its own audit row.
pub enum CallbackError {
    /// `state` mismatch or missing session-bound CSRF value (T2/§4.9.14).
    Csrf,
    /// Upstream identity without a verified email (T14/§4.9.1).
    UnverifiedEmail(openidconnect::SubjectIdentifier),
    /// Anything else: missing params, upstream 5xx, validation failures.
    Upstream(String),
}

/// The callback validation machine: burn the CSRF token, exchange the code
/// with the stashed PKCE verifier, verify the ID token against the stashed
/// nonce, upsert the identity, rotate the session id, bind the owner row.
/// Returns the validated `continue` target. Handlers stay thin; every
/// protocol invariant honored here is listed on the route module (§4.2).
pub(crate) async fn process_callback(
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

    let metadata = provider_metadata(state)
        .await
        .map_err(|err| CallbackError::Upstream(err.to_string()))?;
    let client =
        client_for(state, metadata).map_err(|err| CallbackError::Upstream(err.to_string()))?;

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
    // The owner row is the deletion cascade's index (§4.9 item 8): a login
    // that skips it would strand a session the purge cannot see. Fail the
    // login rather than complete it unbindable (audit 2026-11-15 L7).
    let session_id = session.id().ok_or_else(|| {
        CallbackError::Upstream("session id unavailable after persist".to_owned())
    })?;
    store::sessions::bind(&state.pool, &session_id.to_string(), user.id)
        .await
        .map_err(|err| CallbackError::Upstream(format!("session binding failed: {err}")))?;

    // The successful login is itself an audited event, tagged with the
    // canonical sub (§4.9 item 5) and the upstream subject tag.
    crate::audit::record(
        state,
        crate::audit::AuditEvent {
            actor: crate::audit::ACTOR_USER,
            action: "login.google",
            client_id: None,
            subject: Some(user.sub.as_str()),
            ip: None,
            result: crate::audit::RESULT_OK,
            detail: Some(serde_json::json!({
                "google_subject_tag": crate::audit::subject_tag(
                    &state.config.audit_hmac_key,
                    &identity.subject,
                ),
            })),
        },
    )
    .await;

    Ok(continue_to)
}

fn email_is_verified(claims: &CoreIdTokenClaims) -> bool {
    claims.email_verified() == Some(true)
}
