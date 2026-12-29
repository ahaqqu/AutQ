//! In-process test harness.
//!
//! The seam the architecture doc names (§3): the whole axum router driven via
//! `tower::ServiceExt::oneshot`, against a real SQLite database in shared-cache
//! memory — no HTTP server below the Google upstream boundary (mocked in
//! `mock_google`). Keys here are synthetic fixtures (§4.9 item 7).

#![allow(dead_code)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]

pub mod mock_google;

use std::sync::Arc;

use axum::http::{header, HeaderValue};
use axum::Router;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use tower::ServiceExt;

use autq::config::{Config, Environment};
use autq::state::AppState;

/// Build an app state over an isolated in-memory SQLite database.
pub async fn test_state() -> Arc<AppState> {
    test_state_with_google(String::new()).await
}

/// Like [`test_state`], but with Google sign-in pointed at `issuer`
/// (a mock upstream). Empty issuer ⇒ Google sign-in unconfigured.
pub async fn test_state_with_google(issuer: String) -> Arc<AppState> {
    test_state_full(&issuer, None).await
}

/// Full-control constructor: mock Google issuer + optional admin token for
/// the sealed `/internal/admin` surface.
pub async fn test_state_full(issuer: &str, admin_token: Option<&str>) -> Arc<AppState> {
    test_state_keyring(issuer, admin_token, &[SIGNING_KEY_PEM]).await
}

/// Constructor with an explicit keyring (rotation tests).
pub async fn test_state_keyring(
    issuer: &str,
    admin_token: Option<&str>,
    pems: &[&str],
) -> Arc<AppState> {
    test_state_tuned(issuer, admin_token, pems, 20).await
}

/// Constructor with explicit rate limits (hardening tests).
pub async fn test_state_tuned(
    issuer: &str,
    admin_token: Option<&str>,
    pems: &[&str],
    token_limit_per_sec: u64,
) -> Arc<AppState> {
    let name = format!("autq_test_{}", hex(&random_bytes(8)));
    let url = format!("sqlite://file/{name}?mode=memory&cache=shared");
    let options: SqliteConnectOptions = url.parse().unwrap();
    let options = options
        // WAL is meaningless for memory DBs; the shared cache makes every
        // pooled connection see the same database.
        .busy_timeout(std::time::Duration::from_millis(5_000))
        .foreign_keys(true);

    let pool = SqlitePoolOptions::new()
        .max_connections(1) // single-writer discipline, matches production shape
        .connect_with(options)
        .await
        .unwrap();

    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    // tower-sessions store table (same migration main() performs).
    tower_sessions_sqlx_store::SqliteStore::new(pool.clone())
        .migrate()
        .await
        .unwrap();

    let google_configured = !issuer.is_empty();
    let config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        public_url: "https://autq.test".to_owned(),
        db_url: url,
        environment: Environment::Dev,
        audit_hmac_key: random_bytes(32).try_into().unwrap(),
        google_issuer: if google_configured {
            issuer.to_owned()
        } else {
            "https://accounts.google.com".to_owned()
        },
        google_client_id: google_configured.then(|| "mock-google-client-id".to_owned()),
        google_client_secret: google_configured.then(|| "mock-google-client-secret".to_owned()),
        session_ttl_sliding_secs: 7 * 24 * 3600,
        session_ttl_absolute_secs: 30 * 24 * 3600,
        session_cookie_name: "autq_session".to_owned(),
        session_cookie_secure: false,
        keyring: autq::oidc::keys::Keyring::from_pems(pems).unwrap(),
        admin_token: admin_token.map(str::to_owned),
        m2m_token_ttl_secs: 900,
        rate_limit_authorize_per_sec: 20,
        rate_limit_token_per_sec: token_limit_per_sec,
        rate_limit_login_per_sec: 5,
        rate_limit_callback_per_sec: 10,
        rate_limit_jwks_per_sec: 50,
    };
    AppState::new(pool, config)
}

/// Synthetic RS256 fixture (§4.9 item 7): generated for tests only, never a
/// real secret. Tests exercise RS256 sign/verify end-to-end with it.
pub const SIGNING_KEY_PEM: &str = include_str!("fixtures/test_signing_key.pem");

/// Register a relying party client for protocol tests.
pub async fn register_client(state: &AppState, client_id: &str, redirect_uri: &str) {
    autq::store::clients::insert(
        &state.pool,
        &autq::store::clients::NewClient {
            client_id: client_id.to_owned(),
            kind: autq::store::clients::Kind::Rp,
            redirect_uris: vec![redirect_uri.to_owned()],
            scopes: vec![
                "openid".to_owned(),
                "email".to_owned(),
                "profile".to_owned(),
            ],
            audiences: vec![],
            secret_hash: None,
            public_jwk: None,
            skip_consent: true,
            pkce_required: true,
        },
    )
    .await
    .unwrap();
}

/// Drive the Google sign-in round-trip (steps shared by login/OIDC tests);
/// returns the cookie jar of the authenticated session.
pub async fn login_via_google(
    app: &Router,
    mock: &mock_google::MockGoogle,
    continue_to: &str,
) -> Vec<(String, String)> {
    let (_, jar) = google_roundtrip(
        app,
        mock,
        &format!("/login/google?lang=en&continue={continue_to}"),
        Vec::new(),
        None,
    )
    .await;
    jar
}

/// One full Google round-trip starting at an explicit `/login/google?…`
/// `start_uri` (so callers can carry `prompt=select_account` and an
/// existing session `jar`): AutQ start → mock upstream → AutQ callback.
/// `state_override` rewrites the `state` the upstream returns (tamper
/// tests). Returns the AutQ callback response (whose Location is the
/// post-login landing) and the updated jar.
pub async fn google_roundtrip(
    app: &Router,
    mock: &mock_google::MockGoogle,
    start_uri: &str,
    jar: Vec<(String, String)>,
    state_override: Option<String>,
) -> (
    axum::http::Response<axum::body::Body>,
    Vec<(String, String)>,
) {
    let browser = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let mut jar = jar;

    // 1. Start the OAuth round-trip at AutQ.
    let start = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri(start_uri)
                .header(header::COOKIE, cookie_header(&jar))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start.status(), axum::http::StatusCode::SEE_OTHER);
    capture_cookies(&start, &mut jar);
    let authorize_url = start
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        authorize_url.starts_with(&mock.base_url),
        "authorize URL must point at the upstream: {authorize_url}"
    );
    // The upstream request is a textbook code flow whatever the caller
    // appended to the start URI.
    assert!(authorize_url.contains("response_type=code"));
    assert!(
        authorize_url.contains("client_id=mock-google-client-id"),
        "{authorize_url}"
    );
    assert!(authorize_url.contains("code_challenge_method=S256"));
    assert!(authorize_url.contains("scope=openid"));
    assert!(authorize_url.contains("nonce="), "{authorize_url}");

    // 2. The mock upstream "authenticates" and bounces back with code + state.
    //    No-redirect client: the bounce points at the fake public origin and
    //    the "browser" (this test) follows it manually, as a real one would.
    let bounced = browser.get(&authorize_url).send().await.unwrap();
    assert_eq!(bounced.status(), axum::http::StatusCode::SEE_OTHER);
    let callback_uri = bounced
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    // The upstream bounces to the absolute registered redirect_uri; reduce it
    // to path + query for the in-process request (same-origin in production).
    let callback_path = match callback_uri.find("/login/") {
        Some(idx) => callback_uri[idx..].to_owned(),
        None => callback_uri,
    };
    assert!(
        callback_path.starts_with("/login/google/callback"),
        "{callback_path}"
    );
    let callback_path = match state_override {
        // Swap the returned state for a tampered one.
        Some(tampered) => match query_param(&callback_path, "state") {
            Some(returned) => {
                callback_path.replace(&format!("state={returned}"), &format!("state={tampered}"))
            }
            None => callback_path,
        },
        None => callback_path,
    };

    // 3. Callback at AutQ with the browser's session cookie.
    let callback = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("{callback_path}&lang=en"))
                .header(header::COOKIE, cookie_header(&jar))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(callback.status(), axum::http::StatusCode::SEE_OTHER);
    capture_cookies(&callback, &mut jar);
    (callback, jar)
}

pub fn test_router(state: Arc<AppState>) -> Router {
    autq::routes::build_router(state)
}

/// Install a panic-safe stderr tracing subscriber once per test process so
/// RUST_LOG works in integration tests.
pub fn tracing_init() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        use tracing_subscriber::EnvFilter;
        let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("error"));
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .with_target(false)
            .init();
    });
}

pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    getrandom::fill(&mut buf).unwrap();
    buf
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub async fn body_string(body: axum::body::Body) -> String {
    let bytes = http_body_util::BodyExt::collect(body)
        .await
        .unwrap()
        .to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// Extract `name=value` pairs from `Set-Cookie` headers into a jar
/// (test-only cookie handling; browsers do this properly).
pub fn capture_cookies(
    response: &axum::http::Response<axum::body::Body>,
    jar: &mut Vec<(String, String)>,
) {
    for value in response.headers().get_all(header::SET_COOKIE) {
        let Ok(text) = value.to_str() else { continue };
        let Some(mut pair) = text.split(';').next().map(str::to_owned) else {
            continue;
        };
        if pair.ends_with('=') {
            // removal cookie: drop the entry
            pair.pop();
            let name = pair.clone();
            jar.retain(|(n, _)| n != &name);
            continue;
        }
        if let Some((name, val)) = pair.split_once('=') {
            jar.retain(|(n, _)| n != name);
            jar.push((name.to_owned(), val.to_owned()));
        }
    }
}

pub fn cookie_header(jar: &[(String, String)]) -> HeaderValue {
    let joined = jar
        .iter()
        .map(|(n, v)| format!("{n}={v}"))
        .collect::<Vec<_>>()
        .join("; ");
    HeaderValue::from_str(&joined).unwrap()
}

pub fn query_param(url: &str, name: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=')?;
        if k == name {
            return Some(v.to_owned());
        }
    }
    None
}
