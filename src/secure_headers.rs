//! Secure headers on every response (§4.9 item 4).
//!
//! CSP posture: AutQ's pages are server-rendered HTML with **no script, no
//! frames, no third-party resources** — the policy locks everything down.
//! `form-action` allows only `self` + the Google upstream (the login form
//! is a redirect, but defense in depth for any future form); `connect-src`
//! is `self` (the T6 intent: locked to known origins — the login page never
//! calls out anywhere else). HSTS is set when the deployment runs behind
//! TLS (staging/production); the nginx vhost also sets it (belt+braces).

use axum::extract::{Request, State};
use axum::http::header;
use axum::middleware::Next;
use axum::response::Response;
use std::sync::Arc;

use crate::state::AppState;

pub const CSP: &str = "default-src 'none'; \
script-src 'none'; \
style-src 'unsafe-inline'; \
img-src 'self' https://lh3.googleusercontent.com; \
connect-src 'self'; \
font-src 'none'; \
object-src 'none'; \
base-uri 'none'; \
form-action 'self' https://accounts.google.com; \
frame-ancestors 'none'";

pub async fn secure_headers(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        header::HeaderValue::from_static(CSP),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::X_FRAME_OPTIONS,
        header::HeaderValue::from_static("DENY"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::HeaderName::from_static("cross-origin-opener-policy"),
        header::HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        header::HeaderName::from_static("permissions-policy"),
        header::HeaderValue::from_static("geolocation=(), camera=(), microphone=()"),
    );
    // HSTS behind TLS only (dev serves plain HTTP; a premature HSTS header
    // there would poison localhost).
    if state.config.session_cookie_secure {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            header::HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    response
}
