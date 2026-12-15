//! `GET /.well-known/openid-configuration` (§4.3): OIDC discovery.
//!
//! The v1 profile: no `userinfo_endpoint` (D5 — the token response carries
//! the ID token beside an opaque access token, #50), no refresh tokens,
//! S256 PKCE, RS256, RFC 9207 `iss` support advertised.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

use crate::state::AppState;

pub async fn discovery(State(state): State<Arc<AppState>>) -> Response {
    let issuer = &state.config.public_url;
    let doc = json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/.well-known/jwks.json"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "client_credentials"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid", "email", "profile"],
        "token_endpoint_auth_methods_supported":
            ["none", "client_secret_basic", "private_key_jwt"],
        "code_challenge_methods_supported": ["S256"],
        "claims_supported": ["sub", "email", "email_verified", "name", "picture", "nonce", "iss", "aud", "iat", "exp", "auth_time"],
        "claims_parameter_supported": false,
        "request_parameter_supported": false,
        "request_uri_parameter_supported": false,
        "authorization_response_iss_parameter_supported": true,
    });
    // Fail-closed posture is static: the endpoint describes the protocol
    // surface even while the signing key is unconfigured; consumers attempting
    // a flow will be refused at /authorize and /token.
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "public, max-age=3600")],
        Json(doc),
    )
        .into_response()
}
