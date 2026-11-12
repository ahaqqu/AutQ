//! Google upstream leg (§4.2): AutQ is *Google's* client via `openidconnect`.
//!
//! Provider metadata is discovered lazily once per process (Google's discovery
//! document is stable; a restart refreshes it). Nothing here trusts the token's
//! own headers — verification goes through the crate's JWKS-based verifier.

use openidconnect::core::{CoreClient, CoreProviderMetadata};
use openidconnect::{
    ClientId, ClientSecret, EndpointMaybeSet, EndpointNotSet, EndpointSet, IssuerUrl, RedirectUrl,
    Scope,
};

use crate::error::{AppError, AppResult};
use crate::state::AppState;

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
