//! Per-IP rate limiting (§4.9 item 3): `/authorize`, `/token`, the Google
//! login upstream, and `/.well-known/jwks.json` (item 11 — the JWKS
//! anti-amplification invariant), 429 + `Retry-After` (RumaQ's shape).
//!
//! `governor` in-process token buckets keyed by (scope, client IP) — §4.13
//! is explicit that this is per-process: scale up, never out. The client IP
//! is the socket peer, **except** that a loopback peer's `X-Forwarded-For`
//! is trusted one hop. That trust is safe ONLY while nginx sets
//! `proxy_set_header X-Forwarded-For $remote_addr` (overwrite): with the
//! append-style `proxy_add_x_forwarded_for` the first XFF value would be
//! client-controlled and the bucket keys spoofable. This repo does not own
//! the nginx config (host truth lives in ahaqqu/vps) — verify the overwrite
//! directive there before trusting the deployed behavior (audit
//! 2026-11-15 L20). Direct (unproxied) clients key on their own peer IP;
//! in-process calls without a peer fall back to one shared bucket — the
//! safe direction: stricter, not looser.

// The `expect`s below are construction/posture guarantees (positive quota
// values, a limiter per classified scope), not request handling.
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
    /// `GET /login/google/callback` — the only *unauthenticated* route whose
    /// failure branches write append-only audit rows (audit 2026-11-15 #2:
    /// un-limited, one row per request). Classified into its own scope so a
    /// flood cannot amplify into `audit_log` growth or upstream-leg work.
    GoogleCallback,
    Jwks,
}

impl Scope {
    fn classify(path: &str, method: &axum::http::Method) -> Option<Scope> {
        // HEAD is served by the same handler as GET (axum's `get()` router
        // falls through for HEAD and only strips the response body), so it
        // burns the same per-IP budget — normalizing HEAD to GET-like here
        // closes the bypass (audit 2026-11-15 #1: HEAD previously matched
        // no scope and executed the full handlers un-budgeted).
        let get_like = method == axum::http::Method::GET || method == axum::http::Method::HEAD;
        match path {
            "/authorize" if get_like => Some(Scope::Authorize),
            "/token" if method == axum::http::Method::POST => Some(Scope::Token),
            "/login/google" if get_like => Some(Scope::GoogleLogin),
            "/login/google/callback" if get_like => Some(Scope::GoogleCallback),
            "/.well-known/jwks.json" => Some(Scope::Jwks),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Scope::Authorize => "authorize",
            Scope::Token => "token",
            Scope::GoogleLogin => "google_login",
            Scope::GoogleCallback => "google_callback",
            Scope::Jwks => "jwks",
        }
    }

    fn quota(self, config: &crate::config::Config) -> Quota {
        let n = |v: u64| NonZeroU32::new(v.max(1) as u32).expect("positive quota");
        match self {
            Scope::Authorize => Quota::per_second(n(config.rate_limit_authorize_per_sec)),
            Scope::Token => Quota::per_second(n(config.rate_limit_token_per_sec)),
            Scope::GoogleLogin => Quota::per_second(n(config.rate_limit_login_per_sec)),
            // The callback has its own knob (`AUTQ_RATE_LIMIT_CALLBACK_PER_SEC`,
            // default 10/s — more headroom than the human-paced 5/s login
            // start because a fleet's sign-ins fan out here concurrently,
            // yet tight enough that unauthenticated volume cannot convert
            // one-to-one into audit rows). Not shared with `GoogleLogin`:
            // the two legs of one round-trip have distinct cost shapes
            // (start mints a session row; callback does an upstream token
            // exchange + user upsert), and a shared bucket would let a
            // burst on one leg starve the other.
            Scope::GoogleCallback => Quota::per_second(n(config.rate_limit_callback_per_sec)),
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
            Scope::GoogleCallback,
            Scope::Jwks,
        ] {
            inner.insert(scope, RateLimiter::keyed(scope.quota(config)));
        }
        Self {
            inner: Arc::new(inner),
        }
    }

    /// Housekeeping for governor's keyed stores. Nothing prunes them
    /// automatically — one permanent entry per key ever seen (audit
    /// 2026-11-15 #4: unbounded in-process growth on source-diverse
    /// traffic, restart was the only recovery) — so drop keys whose state
    /// is indistinguishable from fresh and shrink capacity. Invoked hourly
    /// from the sweeper loop, and immediately from the middleware whenever
    /// a limiter exceeds [`LIMITER_MAX_KEYS`].
    pub fn prune_all(&self) {
        for limiter in self.inner.values() {
            limiter.retain_recent();
            limiter.shrink_to_fit();
        }
    }
}

/// Hard cap on keyed-state cardinality per limiter (mirrors the
/// `AUDIT_GATE_MAX_KEYS` discipline): fresh keys always pass their fresh
/// quota, so a distinct-key flood is never throttled by the limiter itself —
/// growth must be bounded here instead of waiting for the hourly sweep.
const LIMITER_MAX_KEYS: usize = 4096;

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

/// One audit row per (scope, ip) per window (see the deny path above). The
/// map is opportunistically pruned when large so key rotation cannot grow
/// it unboundedly; a poisoned lock recovers — this gates bookkeeping, it
/// must never take the middleware down.
const AUDIT_GATE_WINDOW: std::time::Duration = std::time::Duration::from_secs(10);
const AUDIT_GATE_MAX_KEYS: usize = 4096;

fn deny_audit_gate(key: &str) -> bool {
    use std::sync::OnceLock;
    static LAST: OnceLock<std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>> =
        OnceLock::new();
    let map = LAST.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut map = match map.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let now = std::time::Instant::now();
    if map.len() > AUDIT_GATE_MAX_KEYS {
        map.retain(|_, last| now.duration_since(*last) < AUDIT_GATE_WINDOW);
    }
    match map.get(key) {
        Some(last) if now.duration_since(*last) < AUDIT_GATE_WINDOW => false,
        _ => {
            map.insert(key.to_owned(), now);
            true
        }
    }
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

    let limiter = state.limiters.inner.get(&scope).expect("scope limiter");

    // Cardinality cap (audit 2026-11-15 #4): prune regardless of schedule
    // once a limiter's key count exceeds LIMITER_MAX_KEYS.
    if limiter.len() > LIMITER_MAX_KEYS {
        state.limiters.prune_all();
    }

    if limiter.check_key(&key).is_ok() {
        return next.run(req).await;
    }

    // Deny: 429 + Retry-After (§4.9 item 3). Every denial is traced at
    // debug; the AUDIT row is gated to one per (scope, ip) per window so an
    // unauthenticated flood cannot amplify into audit_log growth (§4.9
    // item 5: the trail records the *event*, not each packet).
    tracing::debug!(scope = scope.name(), ip = %client_ip, "rate limit denied");
    if deny_audit_gate(&key) {
        record(
            &state,
            AuditEvent {
                actor: ACTOR_SYSTEM,
                action: "rate_limit.denied",
                client_id: None,
                subject: None,
                ip: Some(&client_ip),
                result: RESULT_DENIED,
                detail: Some(serde_json::json!({ "scope": scope.name() })),
            },
        )
        .await;
    }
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
mod tests;
