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

/// Drive one full login round-trip starting at `start_uri` (an AutQ
/// `/login/google?…` URL, so callers can carry `prompt=select_account` and an
/// existing session `jar`): /login/google → mock Google → callback.
/// Returns (final callback response, cookie jar).
async fn drive_login(
    app: &axum::Router,
    mock: &mock_google::MockGoogle,
    start_uri: &str,
    jar: Vec<(String, String)>,
    state_override: Option<String>,
) -> (axum::http::Response<Body>, Vec<(String, String)>) {
    let mut jar = jar;

    // 1. Start the OAuth round-trip.
    let start = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(start_uri)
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
    // The language toggle stays on the login page.
    assert!(en_body.contains("href=\"/login?lang=id\""));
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
    assert!(id_body.contains("href=\"/login?lang=en\""));
}

/// The `prompt=select_account` hint rides from the login page onto the Google
/// start link; unsupported prompt values are ignored, and the language
/// toggle preserves `continue` + `prompt` context.
#[tokio::test]
async fn login_page_carries_select_account_prompt_to_google() {
    support::tracing_init();
    let state = test_state_with_google(String::new()).await;
    let app = support::test_router(state);

    let selected = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/login?continue=%2F&prompt=select_account")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(selected.status(), StatusCode::OK);
    let body = body_string(selected.into_body()).await;
    assert!(
        body.contains("href=\"/login/google?lang=en&amp;continue=%2F&amp;prompt=select_account\""),
        "start link must carry prompt=select_account: {body}"
    );
    assert!(
        body.contains("href=\"/login?continue=%2F&amp;prompt=select_account&amp;lang=id\""),
        "language toggle must preserve continue + prompt: {body}"
    );

    // Unsupported prompt value: ignored on the login page (no `prompt` on the
    // start link) — `/authorize` is where non-whitelisted prompts are
    // protocol errors.
    let rejected = app
        .oneshot(
            Request::builder()
                .uri("/login?continue=%2F&prompt=login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rejected.status(), StatusCode::OK);
    let body = body_string(rejected.into_body()).await;
    assert!(
        body.contains("href=\"/login/google?lang=en&amp;continue=%2F\""),
        "{body}"
    );
    assert!(!body.contains("prompt=select_account"), "{body}");
}

/// A percent-encoded `lang` key decodes to `lang` at the extractor; the
/// toggle must replace it, not append a second one (which `Query` rejects
/// with 400 — a page whose own language switch is a dead link).
#[tokio::test]
async fn language_toggle_replaces_a_percent_encoded_lang_key() {
    support::tracing_init();
    let state = test_state_with_google(String::new()).await;
    let app = support::test_router(state);

    let page = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/login?la%6Eg=id&notice=csrf")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let body = body_string(page.into_body()).await;
    assert!(
        body.contains("href=\"/login?notice=csrf&amp;lang=en\""),
        "toggle must swap the encoded key, not duplicate it: {body}"
    );

    // The link the page hands out must actually work.
    let followed = app
        .oneshot(
            Request::builder()
                .uri("/login?notice=csrf&lang=en")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(followed.status(), StatusCode::OK);
}

/// `prompt=select_account` on `/login/google` must reach the upstream
/// authorization URL as the OIDC `prompt` request parameter.
#[tokio::test]
async fn select_account_prompt_reaches_google_authorize_url() {
    support::tracing_init();
    let mock = mock_google::MockGoogle::start().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state);

    let start = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/login/google?lang=en&continue=%2F&prompt=select_account")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start.status(), StatusCode::SEE_OTHER);
    let authorize_url = start
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(authorize_url.starts_with(&mock.base_url), "{authorize_url}");
    assert!(
        authorize_url.contains("prompt=select_account"),
        "{authorize_url}"
    );
    // The prompt changes nothing about the protocol round-trip.
    assert!(authorize_url.contains("response_type=code"));
    assert!(authorize_url.contains("nonce="));
    assert!(authorize_url.contains("code_challenge_method=S256"));

    // Without the hint there is no prompt parameter at all.
    let start = app
        .oneshot(
            Request::builder()
                .uri("/login/google?lang=en&continue=%2F")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start.status(), StatusCode::SEE_OTHER);
    let authorize_url = start
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(!authorize_url.contains("prompt="), "{authorize_url}");

    mock.shutdown().await;
}

#[tokio::test]
async fn full_google_signin_establishes_sso_session() {
    support::tracing_init();
    let mock = mock_google::MockGoogle::start().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state.clone());

    let (callback, jar) = drive_login(
        &app,
        &mock,
        "/login/google?lang=en&continue=%2F%3Flang%3Den",
        Vec::new(),
        None,
    )
    .await;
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
    // The account-switch action starts the chooser flow and lands on home.
    assert!(home_body.contains("Switch Google account"));
    assert!(
        home_body
            .contains("href=\"/login/google?lang=en&amp;continue=%2F&amp;prompt=select_account\""),
        "{home_body}"
    );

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

    let (callback, jar_after) = drive_login(
        &app,
        &mock,
        "/login/google?lang=en&continue=%2F",
        Vec::new(),
        None,
    )
    .await;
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

    let (callback, _jar) = drive_login(
        &app,
        &mock,
        "/login/google?lang=en&continue=%2F",
        Vec::new(),
        Some("attacker-state".to_owned()),
    )
    .await;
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

    let (callback, _jar) = drive_login(
        &app,
        &mock,
        "/login/google?lang=en&continue=%2F",
        Vec::new(),
        None,
    )
    .await;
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

    let _ = drive_login(
        &app,
        &mock,
        "/login/google?lang=en&continue=%2F",
        Vec::new(),
        None,
    )
    .await;
    let (sub1,): (String,) = sqlx::query_as("SELECT sub FROM users")
        .fetch_one(&state.pool)
        .await
        .unwrap();

    // Fresh browser session, same Google account.
    let _ = drive_login(
        &app,
        &mock,
        "/login/google?lang=en&continue=%2F",
        Vec::new(),
        None,
    )
    .await;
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

    let (_callback, jar) = drive_login(
        &app,
        &mock,
        "/login/google?lang=en&continue=%2F",
        Vec::new(),
        None,
    )
    .await;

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
    let (callback, _jar) = drive_login(
        &app,
        &mock,
        "/login/google?lang=en&continue=https%3A%2F%2Fevil.example%2Fsteal",
        Vec::new(),
        None,
    )
    .await;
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

/// The full account-switch journey (§4.2/§4.3): sign in as identity A, start
/// the home page's switch action, choose identity B at the mock Google
/// chooser (`prompt=select_account`), and end up with a rotated session
/// speaking for B. The A session is only replaced after Google succeeds —
/// A's session id is alive right up to the callback, and dead afterwards.
#[tokio::test]
async fn switch_google_account_replaces_the_session_after_google_succeeds() {
    support::tracing_init();
    let mock = mock_google::MockGoogle::start_switching().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state.clone());

    // 1. Sign in as identity A.
    let (callback_a, jar_a) = drive_login(
        &app,
        &mock,
        "/login/google?lang=en&continue=%2F",
        Vec::new(),
        None,
    )
    .await;
    assert_eq!(callback_a.status(), StatusCode::SEE_OTHER);
    let pre_switch_session = jar_a
        .iter()
        .find(|(name, _)| name == "autq_session")
        .map(|(_, value)| value.clone())
        .expect("identity A session cookie");

    let home_a = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::COOKIE, cookie_header(&jar_a))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(home_a.status(), StatusCode::OK);
    let home_a_body = body_string(home_a.into_body()).await;
    assert!(home_a_body.contains("parent@example.com"), "{home_a_body}");

    // 2. The switch action from home: second Google hit → identity B.
    let (callback_b, jar_b) = drive_login(
        &app,
        &mock,
        "/login/google?lang=en&continue=%2F&prompt=select_account",
        jar_a,
        None,
    )
    .await;
    assert_eq!(callback_b.status(), StatusCode::SEE_OTHER);
    let landed_b = callback_b
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(landed_b, "/", "continue=/ lands on home, not a loop");

    // 3. The session is now identity B, under a rotated session id.
    let post_switch_session = jar_b
        .iter()
        .find(|(name, _)| name == "autq_session")
        .map(|(_, value)| value.clone())
        .expect("identity B session cookie");
    assert_ne!(
        pre_switch_session, post_switch_session,
        "session identifier must rotate at the switch (§4.9.12)"
    );
    let home_b = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::COOKIE, cookie_header(&jar_b))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(home_b.status(), StatusCode::OK);
    let home_b_body = body_string(home_b.into_body()).await;
    assert!(home_b_body.contains("child@example.com"), "{home_b_body}");
    assert!(!home_b_body.contains("parent@example.com"), "{home_b_body}");

    // 4. Identity A's row survives (both identities exist side by side).
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(count, 2);

    // 5. A's old session id no longer authenticates — replaced, not shared.
    let stale_jar = vec![("autq_session".to_owned(), pre_switch_session)];
    let stale_home = app
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::COOKIE, cookie_header(&stale_jar))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        stale_home.status(),
        StatusCode::SEE_OTHER,
        "the pre-switch session must be gone after the switch"
    );

    mock.shutdown().await;
}

/// Cancelling at Google's chooser (the upstream bounces back with
/// `error=access_denied`) must leave the signed-in session untouched. The
/// switch stashes its OAuth state inside A's *live* session, so this is the
/// path where a premature rotation or deletion would surface.
#[tokio::test]
async fn cancelled_account_switch_keeps_the_signed_in_session() {
    support::tracing_init();
    let mock = mock_google::MockGoogle::start_switching().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state.clone());
    let session_cookie = |jar: &[(String, String)]| {
        jar.iter()
            .find(|(name, _)| name == "autq_session")
            .map(|(_, value)| value.clone())
            .expect("session cookie")
    };

    // Signed in as identity A.
    let jar_a = support::login_via_google(&app, &mock, "%2F").await;
    let pre_switch_session = session_cookie(&jar_a);

    // Start the switch: the OAuth stash is written into A's live session and
    // the browser is pointed at the upstream chooser.
    let start = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/login/google?lang=en&continue=%2F&prompt=select_account")
                .header(header::COOKIE, cookie_header(&jar_a))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start.status(), StatusCode::SEE_OTHER);
    let mut jar = jar_a;
    capture_cookies(&start, &mut jar);
    let authorize_url = start
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        authorize_url.contains("prompt=select_account"),
        "{authorize_url}"
    );
    let state_param = query_param(&authorize_url, "state").expect("state on upstream URL");

    // The user cancels: Google returns error=access_denied with the state.
    let callback = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/login/google/callback?error=access_denied&state={state_param}&lang=en"
                ))
                .header(header::COOKIE, cookie_header(&jar))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(callback.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        callback
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "/login?lang=en&notice=upstream"
    );
    let mut jar_after = jar;
    capture_cookies(&callback, &mut jar_after);

    // A's session — same id, no rotation — still authenticates as A.
    assert_eq!(
        session_cookie(&jar_after),
        pre_switch_session,
        "no rotation before Google succeeds (§4.9.12)"
    );
    let home = app
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::COOKIE, cookie_header(&jar_after))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(home.status(), StatusCode::OK, "home must still render");
    let body = body_string(home.into_body()).await;
    assert!(body.contains("parent@example.com"), "{body}");
    assert!(!body.contains("child@example.com"), "{body}");
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(count, 1, "no identity is created on a cancelled switch");

    mock.shutdown().await;
}

/// An explicitly chosen UI language survives the account switch: the home
/// switch action carries the page's own path + query as the landing target,
/// so `/?lang=id` comes back as `/?lang=id` instead of `/` (which would
/// re-render from Accept-Language).
#[tokio::test]
async fn switch_account_keeps_the_chosen_ui_language() {
    support::tracing_init();
    let mock = mock_google::MockGoogle::start_switching().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state);

    let jar_a = support::login_via_google(&app, &mock, "%2F%3Flang%3Did").await;
    let home = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/?lang=id")
                .header(header::COOKIE, cookie_header(&jar_a))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(home.status(), StatusCode::OK);
    let home_body = body_string(home.into_body()).await;
    assert!(home_body.contains("lang=\"id\""), "{home_body}");
    assert!(
        home_body.contains(
            "href=\"/login/google?lang=id&amp;continue=%2F%3Flang%3Did&amp;prompt=select_account\""
        ),
        "switch link must carry the page's own path + query: {home_body}"
    );

    // Second mock hit → identity B; the landing keeps the id label.
    let (callback, jar_b) = drive_login(
        &app,
        &mock,
        "/login/google?lang=id&continue=%2F%3Flang%3Did&prompt=select_account",
        jar_a,
        None,
    )
    .await;
    assert_eq!(callback.status(), StatusCode::SEE_OTHER);
    let landed = callback
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(landed, "/?lang=id");
    let home_b = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(landed)
                .header(header::COOKIE, cookie_header(&jar_b))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(home_b.status(), StatusCode::OK);
    let home_b_body = body_string(home_b.into_body()).await;
    assert!(home_b_body.contains("lang=\"id\""), "{home_b_body}");
    assert!(home_b_body.contains("child@example.com"), "{home_b_body}");
    assert!(home_b_body.contains("Ganti akun Google"), "{home_b_body}");

    mock.shutdown().await;
}

/// The A1 redesign (owner-approved 2026-12-29): dark espresso stage with
/// gold/berry glows, porcelain card, gold CTA ramp, berry notices/focus
/// rings, cream text — plus `color-scheme: dark` and the `theme-color` meta.
/// CSP stays strict: one inline `<style>`, no scripts, no external assets.
#[tokio::test]
async fn pages_render_on_the_a1_palette() {
    support::tracing_init();
    let state = test_state_with_google(String::new()).await;
    let app = support::test_router(state);

    let login = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::OK);
    let body = body_string(login.into_body()).await;
    for marker in [
        "color-scheme:dark",
        "background:#100D0B",
        "<meta name=\"theme-color\" content=\"#1A1513\">",
        "linear-gradient(180deg,#FFFCF7,#FAF2E5)",
        "linear-gradient(135deg,#FBB924,#EE960B)",
        "#D81661",
        "#C20E56",
        "#980942",
        "#FCE7F0",
        "#211C19",
        "#FFF9F2",
        "<p class=\"brand\">AutQ</p>",
    ] {
        assert!(body.contains(marker), "missing palette marker: {marker}");
    }
    assert!(!body.contains("<script"), "pages must not carry scripts");
    assert!(
        !body.contains("src="),
        "pages must not carry external assets"
    );
}
