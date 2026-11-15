//! A2 acceptance: Google upstream sign-in, bilingual login UI, SSO session
//! cookie — driven end-to-end in-process against the mock Google IdP.

#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]

mod support;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use tower::ServiceExt;

use support::{
    body_string, capture_cookies, cookie_header, mock_google, query_param, test_state_with_google,
};

/// Drive one full login round-trip: /login → /login/google → mock Google →
/// callback. Returns (final callback response, cookie jar).
async fn drive_login(
    app: &axum::Router,
    mock: &mock_google::MockGoogle,
    continue_to: &str,
    state_override: Option<String>,
) -> (axum::http::Response<Body>, Vec<(String, String)>) {
    let mut jar: Vec<(String, String)> = Vec::new();

    // 1. Start the OAuth round-trip.
    let start = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/login/google?lang=en&continue={continue_to}"))
                .header(header::COOKIE, cookie_header(&jar))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start.status(), StatusCode::SEE_OTHER);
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
    assert!(authorize_url.contains("response_type=code"));
    assert!(authorize_url.contains("client_id=mock-google-client-id"));
    assert!(authorize_url.contains("code_challenge_method=S256"));
    assert!(authorize_url.contains("scope=openid"));

    // 2. The upstream "authenticates" and redirects back with code + state.
    //    No-redirect client: the bounce points at the fake public origin and
    //    the "browser" (this test) follows it manually, as a real one would.
    let browser = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let bounced = browser.get(&authorize_url).send().await.unwrap();
    assert_eq!(bounced.status(), StatusCode::SEE_OTHER);
    let callback_uri = bounced
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    // The upstream bounces to the absolute registered redirect_uri; reduce it
    // to path + query for the in-process request (same-origin in production).
    let callback_uri = if let Some(idx) = callback_uri.find("/login/") {
        callback_uri[idx..].to_owned()
    } else {
        callback_uri
    };
    assert!(callback_uri.starts_with("/login/google/callback"));

    // 3. Callback at AutQ with the browser's session cookie.
    let returned_state = query_param(&callback_uri, "state").unwrap();
    let callback_uri = match state_override {
        Some(tampered) => callback_uri.replace(
            &format!("state={returned_state}"),
            &format!("state={tampered}"),
        ),
        None => callback_uri,
    };
    let callback_path = format!("{callback_uri}&lang=en");
    let callback = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(callback_path)
                .header(header::COOKIE, cookie_header(&jar))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    capture_cookies(&callback, &mut jar);
    let _ = returned_state;
    (callback, jar)
}

#[tokio::test]
async fn login_page_renders_english_and_indonesian() {
    support::tracing_init();
    let state = test_state_with_google(String::new()).await;
    let app = support::test_router(state);

    let en = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(en.status(), StatusCode::OK);
    // The page must be text/html: axum maps a bare String handler return to
    // text/plain, and with nosniff browsers then refuse to render it (found
    // live during the staging Gate 3 browser run).
    assert_eq!(
        en.headers().get(axum::http::header::CONTENT_TYPE).unwrap(),
        "text/html; charset=utf-8"
    );
    let en_body = body_string(en.into_body()).await;
    assert!(en_body.contains("Sign in with Google"));
    assert!(en_body.contains("href=\"/login/google"));
    assert!(en_body.contains("Bahasa Indonesia"));

    let id = app
        .oneshot(
            Request::builder()
                .uri("/login?lang=id")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(id.status(), StatusCode::OK);
    let id_body = body_string(id.into_body()).await;
    assert!(id_body.contains("Masuk dengan Google"));
    assert!(id_body.contains("lang=\"id\""));
    assert!(id_body.contains(">English<"));
}

#[tokio::test]
async fn full_google_signin_establishes_sso_session() {
    support::tracing_init();
    let mock = mock_google::MockGoogle::start().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state.clone());

    let (callback, jar) = drive_login(&app, &mock, "/?lang=en", None).await;
    assert_eq!(callback.status(), StatusCode::SEE_OTHER);
    let landed = callback
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(landed, "/?lang=en");

    // The home page now shows the signed-in identity.
    let home = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::COOKIE, cookie_header(&jar))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(home.status(), StatusCode::OK);
    let home_body = body_string(home.into_body()).await;
    assert!(home_body.contains("parent@example.com"));
    assert!(home_body.contains("Sign out"));

    // Canonical identity was created.
    let users: (String,) = sqlx::query_as("SELECT sub FROM users WHERE google_subject = ?")
        .bind(&mock.subject)
        .fetch_all(&state.pool)
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(users.0.len(), 26, "sub is a ULID");

    // Audit: one successful login.
    let rows = autq::audit::recent(&state, 50).await.unwrap();
    assert!(
        rows.iter()
            .any(|r| r.action == "login.google" && r.result == "ok"),
        "successful login must be audited"
    );

    mock.shutdown().await;
}

#[tokio::test]
async fn session_identifier_rotates_at_login() {
    support::tracing_init();
    let mock = mock_google::MockGoogle::start().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state);

    let mut jar: Vec<(String, String)> = Vec::new();
    let start = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/login/google?lang=en")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    capture_cookies(&start, &mut jar);
    let pre_login_cookie = jar
        .iter()
        .find(|(n, _)| n == "autq_session")
        .map(|(_, v)| v.clone())
        .expect("anonymous session cookie set at sign-in start");

    let (callback, jar_after) = drive_login(&app, &mock, "/", None).await;
    assert_eq!(callback.status(), StatusCode::SEE_OTHER);
    let post_login_cookie = jar_after
        .iter()
        .find(|(n, _)| n == "autq_session")
        .map(|(_, v)| v.clone())
        .expect("authenticated session cookie set");
    assert_ne!(
        pre_login_cookie, post_login_cookie,
        "session identifier must rotate at login (§4.9.12)"
    );

    mock.shutdown().await;
}

#[tokio::test]
async fn state_mismatch_is_rejected() {
    support::tracing_init();
    let mock = mock_google::MockGoogle::start().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state.clone());

    let (callback, _jar) = drive_login(&app, &mock, "/", Some("attacker-state".to_owned())).await;
    assert_eq!(callback.status(), StatusCode::SEE_OTHER);
    let landed = callback
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        landed.contains("notice=csrf"),
        "state mismatch → csrf notice, got {landed}"
    );

    // No user, no session, audit row with denied result.
    let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(users, 0);
    let rows = autq::audit::recent(&state, 50).await.unwrap();
    assert!(rows
        .iter()
        .any(|r| r.action == "login.google" && r.result == "denied"));

    mock.shutdown().await;
}

#[tokio::test]
async fn unverified_google_email_fails_closed() {
    support::tracing_init();
    let mock = mock_google::MockGoogle::start_unverified().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state.clone());

    let (callback, _jar) = drive_login(&app, &mock, "/", None).await;
    assert_eq!(callback.status(), StatusCode::SEE_OTHER);
    let landed = callback
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(landed.contains("notice=unverified"), "got {landed}");

    // Fail closed: no account creation (T14).
    let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(users, 0);

    mock.shutdown().await;
}

#[tokio::test]
async fn second_login_upserts_same_sub() {
    support::tracing_init();
    let mock = mock_google::MockGoogle::start().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state.clone());

    let _ = drive_login(&app, &mock, "/", None).await;
    let (sub1,): (String,) = sqlx::query_as("SELECT sub FROM users")
        .fetch_one(&state.pool)
        .await
        .unwrap();

    // Fresh browser session, same Google account.
    let _ = drive_login(&app, &mock, "/", None).await;
    let (sub2,): (String,) = sqlx::query_as("SELECT sub FROM users")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(
        sub1, sub2,
        "upsert by google_subject must keep the immutable sub"
    );
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(count, 1);

    mock.shutdown().await;
}

#[tokio::test]
async fn logout_ends_the_sso_session() {
    support::tracing_init();
    let mock = mock_google::MockGoogle::start().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state.clone());

    let (_callback, jar) = drive_login(&app, &mock, "/", None).await;

    let logout = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/logout?lang=en")
                .header(header::COOKIE, cookie_header(&jar))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout.status(), StatusCode::SEE_OTHER);
    let landed = logout
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(landed.contains("notice=signed_out"));

    // The old session cookie no longer authenticates: home redirects to login.
    let home = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::COOKIE, cookie_header(&jar))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(home.status(), StatusCode::SEE_OTHER);

    // session_owners row cleaned up.
    let bound: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM session_owners")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(bound, 0);

    mock.shutdown().await;
}

#[tokio::test]
async fn open_redirect_via_continue_is_contained() {
    support::tracing_init();
    let mock = mock_google::MockGoogle::start().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state);

    // A scheme-carrying "continue" must be normalized to "/".
    let (callback, _jar) = drive_login(&app, &mock, "https://evil.example/steal", None).await;
    assert_eq!(callback.status(), StatusCode::SEE_OTHER);
    let landed = callback
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(landed, "/", "unsafe continue falls back to /");

    mock.shutdown().await;
}

/// Authentication is the `(USER_ID, CREATED_AT)` pair (audit 2026-11-15 L6):
/// a session that authenticates but lacks the creation marker can never pass
/// the absolute cap while the layer keeps sliding its inactivity window, so
/// `current_user_id` destroys it instead of honoring it.
#[tokio::test]
async fn session_without_creation_marker_is_destroyed_fail_closed() {
    support::tracing_init();
    let state = test_state_with_google(String::new()).await;
    let store = std::sync::Arc::new(tower_sessions::MemoryStore::default());

    // Authenticated shape minus the marker: destroyed, not honored.
    let session = tower_sessions::Session::new(None, store.clone(), None);
    session
        .insert(autq::session_keys::USER_ID, 42_i64)
        .await
        .unwrap();
    assert_eq!(
        autq::routes::home::current_user_id(&session, &state).await,
        None,
        "missing marker fails closed"
    );

    // The full pair authenticates (and slides last_seen).
    let session = tower_sessions::Session::new(None, store.clone(), None);
    session
        .insert(autq::session_keys::USER_ID, 42_i64)
        .await
        .unwrap();
    session
        .insert(
            autq::session_keys::CREATED_AT,
            autq::util::time::now_ms() as i64,
        )
        .await
        .unwrap();
    assert_eq!(
        autq::routes::home::current_user_id(&session, &state).await,
        Some(42)
    );
}
