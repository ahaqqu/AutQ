//! Per-IP rate limiting (§4.9 item 3): `/authorize`, `/token`, the Google
//! login upstream, and `/.well-known/jwks.json` (item 11 — the JWKS
//! anti-amplification invariant), 429 + `Retry-After` (RumaQ's shape).
//!
//! `governor` in-process token buckets keyed by (scope, client IP) — §4.13
//! is explicit that this is per-process: scale up, never out. The client IP
//! is the socket peer, **except** that a loopback peer's `X-Forwarded-For`
//! is trusted one hop: in the deployed topology (nginx on 127.0.0.1, A7)
//! the socket peer is nginx for every public request, and nginx *overwrites*
//! XFF with `$remote_addr`, so the first XFF value is the real client and
//! cannot be spoofed. Direct (unproxied) clients key on their own peer IP;
//! in-process calls without a peer fall back to one shared bucket — the
//! safe direction: stricter, not looser.

// Middleware invariants: the `expect`s below are construction/posture
// guarantees (positive quotas, limiters always built), not request handling.
#![allow(clippy::expect_used)]

use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::header;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use governor::{Quota, RateLimiter};

use crate::audit::{record, AuditEvent, ACTOR_SYSTEM, RESULT_DENIED};
use crate::state::AppState;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Scope {
    Authorize,
    Token,
    GoogleLogin,
    Jwks,
}

impl Scope {
    fn classify(path: &str, method: &axum::http::Method) -> Option<Scope> {
        match (method, path) {
            (m, "/authorize") if m == axum::http::Method::GET => Some(Scope::Authorize),
            (m, "/token") if m == axum::http::Method::POST => Some(Scope::Token),
            (m, "/login/google") if m == axum::http::Method::GET => Some(Scope::GoogleLogin),
            (_, "/.well-known/jwks.json") => Some(Scope::Jwks),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Scope::Authorize => "authorize",
            Scope::Token => "token",
            Scope::GoogleLogin => "google_login",
            Scope::Jwks => "jwks",
        }
    }

    fn quota(self, config: &crate::config::Config) -> Quota {
        let n = |v: u64| NonZeroU32::new(v.max(1) as u32).expect("positive quota");
        match self {
            Scope::Authorize => Quota::per_second(n(config.rate_limit_authorize_per_sec)),
            Scope::Token => Quota::per_second(n(config.rate_limit_token_per_sec)),
            Scope::GoogleLogin => Quota::per_second(n(config.rate_limit_login_per_sec)),
            // JWKS: RPs revalidate at most ~1/min after rotation; a small
            // burst covers a fleet fanning out (§4.9 item 11).
            Scope::Jwks => Quota::per_second(n(config.rate_limit_jwks_per_sec)),
        }
    }
}

type KeyedLimiter = RateLimiter<
    String,
    governor::state::keyed::DashMapStateStore<String>,
    governor::clock::DefaultClock,
>;

/// The limiter set, built once at router construction.
#[derive(Clone)]
pub struct Limiters {
    inner: Arc<std::collections::HashMap<Scope, KeyedLimiter>>,
}

impl Limiters {
    pub fn new(config: &crate::config::Config) -> Self {
        let mut inner = std::collections::HashMap::new();
        for scope in [
            Scope::Authorize,
            Scope::Token,
            Scope::GoogleLogin,
            Scope::Jwks,
        ] {
            inner.insert(scope, RateLimiter::keyed(scope.quota(config)));
        }
        Self {
            inner: Arc::new(inner),
        }
    }
}

/// The client IP for bucket keying: the socket peer itself, except that a
/// **loopback** peer's `X-Forwarded-For` is trusted one hop (the nginx proxy
/// overwrites XFF with the real `$remote_addr`, so the first value is the
/// client and cannot be spoofed from outside). A non-loopback peer keys on
/// its own IP — a direct attacker cannot widen their limit by sending XFF.
/// No peer (in-process oneshot) → one shared bucket.
fn bucket_ip(peer: Option<SocketAddr>, forwarded_for: Option<&str>) -> String {
    if let Some(peer) = peer {
        if peer.ip().is_loopback() {
            if let Some(ip) = forwarded_for
                .and_then(|v| v.split(',').next())
                .map(str::trim)
                .and_then(|v| v.parse::<std::net::IpAddr>().ok())
            {
                return ip.to_string();
            }
        }
        return peer.ip().to_string();
    }
    "shared".to_owned()
}

/// The middleware (registered via `from_fn_with_state`).
pub async fn rate_limit(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let Some(scope) = Scope::classify(req.uri().path(), req.method()) else {
        return next.run(req).await;
    };

    let peer = req
        .extensions()
        .get::<axum::extract::ConnectInfo<SocketAddr>>()
        .map(|info| info.0);
    let forwarded_for = req
        .headers()
        .get(axum::http::HeaderName::from_static("x-forwarded-for"))
        .and_then(|v| v.to_str().ok());
    let client_ip = bucket_ip(peer, forwarded_for);
    let key = format!("{}:{client_ip}", scope.name());

    let limiter = state
        .limiters
        .as_ref()
        .expect("limiters configured")
        .inner
        .get(&scope)
        .expect("scope limiter");

    if limiter.check_key(&key).is_ok() {
        return next.run(req).await;
    }

    // Deny: 429 + Retry-After, audited (§4.9 items 3/5).
    record(
        &state,
        AuditEvent {
            actor: ACTOR_SYSTEM,
            action: "rate_limit.denied",
            client_id: None,
            subject: None,
            ip: Some(&key),
            result: RESULT_DENIED,
            detail: Some(serde_json::json!({ "scope": scope.name() })),
        },
    )
    .await;
    (
        axum::http::StatusCode::TOO_MANY_REQUESTS,
        [
            (header::RETRY_AFTER, "1".to_owned()),
            (header::CACHE_CONTROL, "no-store".to_owned()),
        ],
        Json(serde_json::json!({
            "error": "rate_limited",
            "message": "too many requests; retry later",
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::net::IpAddr;

    fn addr(ip: &str) -> Option<SocketAddr> {
        Some(SocketAddr::new(ip.parse::<IpAddr>().unwrap(), 44444))
    }

    #[test]
    fn loopback_peer_trusts_xff_one_hop() {
        // The deployed topology: nginx on loopback, real client in XFF.
        assert_eq!(
            bucket_ip(addr("127.0.0.1"), Some("203.0.113.7")),
            "203.0.113.7"
        );
        assert_eq!(
            bucket_ip(addr("::1"), Some("203.0.113.7, 10.0.0.1")),
            "203.0.113.7"
        );
    }

    #[test]
    fn garbage_or_missing_xff_falls_back_to_peer() {
        assert_eq!(bucket_ip(addr("127.0.0.1"), None), "127.0.0.1");
        assert_eq!(bucket_ip(addr("127.0.0.1"), Some("not-an-ip")), "127.0.0.1");
        assert_eq!(bucket_ip(addr("127.0.0.1"), Some("")), "127.0.0.1");
    }

    #[test]
    fn non_loopback_peer_keys_on_itself_even_with_xff() {
        // A direct attacker cannot widen their limit by sending XFF.
        assert_eq!(
            bucket_ip(addr("203.0.113.9"), Some("1.2.3.4")),
            "203.0.113.9"
        );
    }

    #[test]
    fn no_peer_uses_the_shared_bucket() {
        assert_eq!(bucket_ip(None, Some("1.2.3.4")), "shared");
        assert_eq!(bucket_ip(None, None), "shared");
    }
}
