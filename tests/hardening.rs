//! A9 acceptance: rate limiting (429 + Retry-After + audit), secure headers
//! on every response, and the locked CSP posture (§4.9 items 3/4).

#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]

mod support;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use tower::ServiceExt;

use support::{body_string, test_state_tuned, test_state_with_google};

#[tokio::test]
async fn secure_headers_on_every_response() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state);

    // JSON endpoint.
    let health = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let csp = health
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(csp.contains("default-src 'none'"));
    assert!(csp.contains("frame-ancestors 'none'"), "§4.9 item 4");
    assert!(
        csp.contains("form-action 'self' https://accounts.google.com"),
        "login form locked to Google (T6 intent)"
    );
    assert!(
        csp.contains("connect-src 'self'"),
        "no third-party connect targets"
    );
    assert!(csp.contains("script-src 'none'"), "pages carry no script");
    assert_eq!(
        health
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .unwrap(),
        "nosniff"
    );
    assert_eq!(
        health.headers().get(header::X_FRAME_OPTIONS).unwrap(),
        "DENY"
    );
    assert_eq!(
        health.headers().get(header::REFERRER_POLICY).unwrap(),
        "no-referrer"
    );
    // Dev runs without TLS: no HSTS (a premature HSTS header poisons localhost).
    assert!(health
        .headers()
        .get(header::STRICT_TRANSPORT_SECURITY)
        .is_none());

    // HTML page and error page carry the same posture.
    for uri in ["/login", "/definitely-not-here"] {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .unwrap(),
            csp.as_str(),
            "identical CSP on {uri}"
        );
        assert_eq!(
            response
                .headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .unwrap(),
            "nosniff"
        );
    }

    mock.shutdown().await;
}

#[tokio::test]
async fn hsts_appears_only_for_tls_deployments() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_tuned(&mock.base_url, None, &[support::SIGNING_KEY_PEM], 20).await;

    // TLS deployment posture: Secure cookie ⇒ HSTS present.
    let tls_state = {
        let mut config = (*state.config).clone();
        config.session_cookie_secure = true;
        let mut app_state = (*state).clone();
        app_state.config = std::sync::Arc::new(config);
        std::sync::Arc::new(app_state)
    };
    let app = support::test_router(tls_state);
    let health = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let hsts = health
        .headers()
        .get(header::STRICT_TRANSPORT_SECURITY)
        .unwrap();
    assert_eq!(hsts, "max-age=31536000; includeSubDomains");

    // Plain-HTTP dev posture: no HSTS (it would poison localhost).
    let app = support::test_router(state);
    let health = app
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(health
        .headers()
        .get(header::STRICT_TRANSPORT_SECURITY)
        .is_none());

    mock.shutdown().await;
}

#[tokio::test]
async fn token_rate_limit_returns_429_with_retry_after_and_audits() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    // 2 req/s: the third request inside the same second must be limited.
    let state = test_state_tuned(&mock.base_url, None, &[support::SIGNING_KEY_PEM], 2).await;
    let app = support::test_router(state.clone());

    let send = |app: &axum::Router| {
        let app = app.clone();
        async move {
            app.oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=authorization_code&code=x&client_id=probe&code_verifier=y",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
        }
    };

    let first = send(&app).await;
    let second = send(&app).await;
    let third = send(&app).await;
    let fourth = send(&app).await;

    // The first two pass the limiter (they fail downstream as invalid_grant —
    // not our concern here); the rest are 429 with Retry-After.
    assert_ne!(first.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_ne!(second.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(third.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(fourth.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry_after = fourth
        .headers()
        .get(header::RETRY_AFTER)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(retry_after.parse::<u64>().unwrap() >= 1);
    let body: serde_json::Value =
        serde_json::from_str(&body_string(fourth.into_body()).await).unwrap();
    assert_eq!(body["error"], "rate_limited");

    // Denials audited (§4.9 item 5).
    let rows = autq::audit::recent(&state, 50).await.unwrap();
    assert!(rows
        .iter()
        .any(|r| r.action == "rate_limit.denied" && r.result == "denied"));

    mock.shutdown().await;
}

#[tokio::test]
async fn jwks_rate_limit_caps_amplification() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    // §4.9 item 11: random kids must not force unbounded refetches. The JWKS
    // bucket (50/s default; 1/s here) caps the AutQ-side cost.
    let state = test_state_tuned(&mock.base_url, None, &[support::SIGNING_KEY_PEM], 20).await;
    // Rebuild with a tight JWKS budget by constructing Limiters directly.
    let state = {
        let mut config = (*state.config).clone();
        config.rate_limit_jwks_per_sec = 1;
        let mut app_state = (*state).clone();
        app_state.limiters = Some(autq::ratelimit::Limiters::new(&config));
        app_state.config = std::sync::Arc::new(config);
        std::sync::Arc::new(app_state)
    };
    let app = support::test_router(state.clone());

    let send = |app: &axum::Router| {
        let app = app.clone();
        async move {
            app.oneshot(
                Request::builder()
                    .uri("/.well-known/jwks.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
        }
    };

    let first = send(&app).await;
    assert_eq!(first.status(), StatusCode::OK);
    let mut saw_429 = false;
    for _ in 0..5 {
        let response = send(&app).await;
        if response.status() == StatusCode::TOO_MANY_REQUESTS {
            saw_429 = true;
            break;
        }
    }
    assert!(saw_429, "JWKS bucket must cap refetch amplification");

    mock.shutdown().await;
}

#[tokio::test]
async fn non_limited_paths_are_unaffected() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_tuned(&mock.base_url, None, &[support::SIGNING_KEY_PEM], 1).await;
    let app = support::test_router(state);

    // /healthz and /login are not in the limited set: they answer normally.
    for _ in 0..4 {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    mock.shutdown().await;
}
