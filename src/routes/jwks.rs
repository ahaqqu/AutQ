//! `GET /.well-known/jwks.json` (§4.4): the public signing keys, each with a
//! `kid` (RFC 7638 thumbprint). A3 serves the single current key; A5
//! generalizes to rotation with overlap, ETag, and a rate limit (§4.9 item
//! 11). Fail closed: 503 while no key is configured.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use jsonwebtoken::jwk::JwkSet;

use crate::state::AppState;

pub async fn jwks(State(state): State<Arc<AppState>>) -> Response {
    let Some(key) = state.config.signing_key.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": "keys_unavailable" })),
        )
            .into_response();
    };
    let set = JwkSet {
        keys: vec![key.public_jwk().clone()],
    };
    (
        StatusCode::OK,
        [(
            header::CACHE_CONTROL,
            // Relying parties cache ≥ 15 min and revalidate (§4.4); ETag-based
            // revalidation arrives with rotation in A5.
            "public, max-age=900",
        )],
        Json(set),
    )
        .into_response()
}
