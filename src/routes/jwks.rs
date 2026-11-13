//! `GET /.well-known/jwks.json` (§4.4): the public signing keys, each with a
//! `kid` (RFC 7638 thumbprint). Rotation with overlap (A5): current +
//! overlapping keys are served together; `ETag` + `Cache-Control` let relying
//! parties revalidate cheaply (§4.4 hardening — the AutQ half of the
//! anti-amplification invariant; the per-IP rate limit lands in A9).
//! Fail closed: 503 while no key is configured.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use jsonwebtoken::jwk::JwkSet;
use sha2::{Digest, Sha256};

use crate::state::AppState;

pub async fn jwks(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if state.config.keyring.is_empty() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": "keys_unavailable" })),
        )
            .into_response();
    }
    let set = JwkSet {
        keys: state
            .config
            .keyring
            .keys()
            .iter()
            .map(|key| key.public_jwk().clone())
            .collect(),
    };
    let body = serde_json::to_string(&set).unwrap_or_default();

    // ETag = SHA-256 of the exact payload (strong validator): a key set
    // change always changes the tag, so RP revalidation is cheap and exact.
    let etag = format!("\"{}\"", crate::util::hex(&Sha256::digest(body.as_bytes())));
    if headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            // `*` matches the resource itself (RFC 9110 §13.1.2): it exists
            // whenever keys are configured — the 503 above failed closed
            // otherwise.
            v.trim() == "*"
                || v.split(',')
                    .map(str::trim)
                    .any(|candidate| candidate == etag)
        })
        .unwrap_or(false)
    {
        return (
            StatusCode::NOT_MODIFIED,
            [
                (header::ETAG, etag.as_str()),
                (header::CACHE_CONTROL, "public, max-age=900"),
            ],
        )
            .into_response();
    }

    (
        StatusCode::OK,
        [
            (header::ETAG, etag.as_str()),
            // Relying parties cache ≥ 15 min and revalidate by ETag (§4.4).
            (header::CACHE_CONTROL, "public, max-age=900"),
        ],
        Json(set),
    )
        .into_response()
}
