//! A3 acceptance: the minimal first-party OIDC core (§4.3) — /authorize +
//! /token (authorization_code + PKCE) + discovery + JWKS — driven in-process,
//! including the conformance subset that A8 promotes to the release gate:
//! exact redirect match, `state`/`nonce` enforcement, code replay, PKCE
//! S256-only, wrong-`aud`, expired codes, RFC 9207 `iss`.

#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]

mod support;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

use support::{
    body_string, cookie_header, login_via_google, query_param, register_client,
    test_state_with_google,
};

const RP_CLIENT: &str = "bayiq";
const RP_REDIRECT: &str = "https://bayiq.test/auth/callback";
const RP_VERIFIER: &str = "test-verifier-test-verifier-test-verifier-test-verifier-01";

fn challenge_for(verifier: &str) -> String {
    support::hex(&Sha256::digest(verifier.as_bytes()));
    autq::util::b64url_encode(&Sha256::digest(verifier.as_bytes()))
}

/// Standard authorize URL used across the conformance cases.
fn authorize_url(challenge: &str, state: &str, nonce: &str, redirect: &str) -> String {
    format!(
        "/authorize?response_type=code&client_id={RP_CLIENT}&redirect_uri={}&\
         scope=openid%20email%20profile&state={state}&nonce={nonce}&\
         code_challenge={challenge}&code_challenge_method=S256",
        autq::util::percent_encode_component(redirect),
    )
}

async fn exchange_code(
    app: &axum::Router,
    code: &str,
    verifier: &str,
) -> (StatusCode, serde_json::Value) {
    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&client_id={RP_CLIENT}&code_verifier={verifier}",
        autq::util::percent_encode_component(code),
        autq::util::percent_encode_component(RP_REDIRECT),
    );
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let json: serde_json::Value = serde_json::from_str(&body_string(response.into_body()).await)
        .unwrap_or(serde_json::Value::Null);
    (status, json)
}

/// The complete happy path: login → authorize → code → token → verified ID
/// token against the published JWKS.
#[tokio::test]
async fn full_code_flow_issues_verifiable_id_token() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state.clone());
    register_client(&state, RP_CLIENT, RP_REDIRECT).await;

    let jar = login_via_google(&app, &mock, "/").await;

    let nonce = "test-nonce-value-000000001";
    let challenge = challenge_for(RP_VERIFIER);
    let authorize = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(authorize_url(
                    &challenge,
                    "rp-state-1234567890",
                    nonce,
                    RP_REDIRECT,
                ))
                .header(header::COOKIE, cookie_header(&jar))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(authorize.status(), StatusCode::SEE_OTHER);
    let redirect = authorize
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(redirect.starts_with(RP_REDIRECT));
    assert_eq!(
        query_param(&redirect, "state"),
        Some("rp-state-1234567890".to_owned())
    );
    // RFC 9207: `iss` in the authorization response (T3).
    assert_eq!(
        query_param(&redirect, "iss").map(|v| percent_decode(&v)),
        Some("https://autq.test".to_owned())
    );
    let code = query_param(&redirect, "code").expect("code in redirect");

    let (status, json) = exchange_code(&app, &code, RP_VERIFIER).await;
    assert_eq!(status, StatusCode::OK, "token exchange: {json}");
    let id_token = json["id_token"].as_str().expect("id_token present");
    // OIDC Core §3.1.3.3: the response carries a fresh opaque bearer
    // access_token beside the ID token, so standard RPs can complete the flow.
    let access_token = json["access_token"].as_str().expect("access_token present");
    assert!(!access_token.is_empty(), "access_token non-empty: {json}");
    assert_eq!(
        json["token_type"].as_str(),
        Some("Bearer"),
        "token_type: {json}"
    );
    // RFC 6749 §5.1: `expires_in` is a lifetime in seconds, not a timestamp.
    assert_eq!(json["expires_in"].as_u64(), Some(300), "expires_in: {json}");
    assert_eq!(
        json["scope"].as_str(),
        Some("openid email profile"),
        "scope: {json}"
    );

    // Verify against the PUBLISHED JWKS (the RP's verification path).
    let jwks = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/jwks.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(jwks.status(), StatusCode::OK);
    let jwks_json: serde_json::Value =
        serde_json::from_str(&body_string(jwks.into_body()).await).unwrap();
    let kid_header = jsonwebtoken::decode_header(id_token).unwrap().kid.unwrap();
    let keys = jwks_json["keys"].as_array().unwrap();
    let jwk: jsonwebtoken::jwk::Jwk = keys
        .iter()
        .find(|k| k["kid"] == kid_header.as_str())
        .map(|k| serde_json::from_value(k.clone()).unwrap())
        .expect("token kid must exist in JWKS");

    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&["https://autq.test"]);
    validation.set_audience(&[RP_CLIENT]);
    let claims = jsonwebtoken::decode::<serde_json::Value>(
        id_token,
        &DecodingKey::from_jwk(&jwk).unwrap(),
        &validation,
    )
    .unwrap()
    .claims;
    assert_eq!(
        claims["nonce"], nonce,
        "nonce echoed into the ID token (D6)"
    );
    assert_eq!(claims["email"], "parent@example.com");
    assert_eq!(claims["email_verified"], true);
    assert_eq!(claims["name"], "Test Parent");
    // sub is the immutable ULID minted at first login.
    let (sub,): (String,) = sqlx::query_as("SELECT sub FROM users")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(claims["sub"], sub);

    // Audit trail: grant + issuance.
    let rows = autq::audit::recent(&state, 50).await.unwrap();
    assert!(rows
        .iter()
        .any(|r| r.action == "authorize.grant" && r.result == "ok"));
    assert!(rows
        .iter()
        .any(|r| r.action == "token.issue" && r.result == "ok"));

    mock.shutdown().await;
}

/// §3.1.3.3 conformance across two independent flows: every token response
/// carries an opaque bearer `access_token` minted fresh per issuance (never
/// repeated between flows), `token_type: "Bearer"`, and the unchanged
/// `expires_in`/`scope` semantics.
#[tokio::test]
async fn full_code_flow_access_token_is_fresh_bearer_per_flow() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state.clone());
    register_client(&state, RP_CLIENT, RP_REDIRECT).await;

    let challenge = challenge_for(RP_VERIFIER);
    let mut first_access_token: Option<String> = None;
    for round in 0..2u8 {
        let jar = login_via_google(&app, &mock, "/").await;
        let authorize = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(authorize_url(
                        &challenge,
                        &format!("rp-state-{round:017}"),
                        &format!("test-nonce-{round:012}"),
                        RP_REDIRECT,
                    ))
                    .header(header::COOKIE, cookie_header(&jar))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authorize.status(), StatusCode::SEE_OTHER);
        let redirect = authorize
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let code = query_param(&redirect, "code").expect("code in redirect");

        let (status, json) = exchange_code(&app, &code, RP_VERIFIER).await;
        assert_eq!(status, StatusCode::OK, "token exchange: {json}");
        let access_token = json["access_token"].as_str().expect("access_token present");
        assert!(!access_token.is_empty(), "access_token non-empty: {json}");
        assert_eq!(json["token_type"].as_str(), Some("Bearer"));
        assert_eq!(json["expires_in"].as_u64(), Some(300), "expires_in: {json}");
        assert_eq!(json["scope"].as_str(), Some("openid email profile"));
        if let Some(previous) = &first_access_token {
            assert_ne!(
                access_token, previous,
                "each flow mints a fresh access_token"
            );
        }
        first_access_token = Some(access_token.to_owned());
    }

    mock.shutdown().await;
}

#[tokio::test]
async fn discovery_advertises_the_v1_profile() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/.well-known/openid-configuration")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let doc: serde_json::Value =
        serde_json::from_str(&body_string(response.into_body()).await).unwrap();
    assert_eq!(doc["issuer"], "https://autq.test");
    assert_eq!(doc["authorization_endpoint"], "https://autq.test/authorize");
    assert_eq!(doc["token_endpoint"], "https://autq.test/token");
    assert_eq!(doc["jwks_uri"], "https://autq.test/.well-known/jwks.json");
    assert_eq!(
        doc["id_token_signing_alg_values_supported"][0], "RS256",
        "RS256 only (§9.1 default)"
    );
    assert_eq!(doc["code_challenge_methods_supported"][0], "S256");
    assert!(
        doc.get("userinfo_endpoint").is_none(),
        "Rev 2 D5: no /userinfo in v1"
    );
    assert_eq!(doc["authorization_response_iss_parameter_supported"], true);

    mock.shutdown().await;
}

#[tokio::test]
async fn exact_redirect_match_enforced_no_wildcards() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state.clone());
    register_client(&state, RP_CLIENT, RP_REDIRECT).await;
    let jar = login_via_google(&app, &mock, "/").await;

    // A prefix of the registered URI must NOT be accepted (§4.9 item 2).
    let evil = "https://bayiq.test/auth/callback.evil.example";
    let challenge = challenge_for(RP_VERIFIER);
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(authorize_url(
                    &challenge,
                    "state-value-0000001",
                    "nonce-value-00000001",
                    evil,
                ))
                .header(header::COOKIE, cookie_header(&jar))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::BAD_REQUEST,
        "no redirect to unvalidated URI"
    );

    mock.shutdown().await;
}

#[tokio::test]
async fn unknown_client_rejected_without_redirect() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state.clone());
    let jar = login_via_google(&app, &mock, "/").await;
    register_client(&state, RP_CLIENT, RP_REDIRECT).await;

    let challenge = challenge_for(RP_VERIFIER);
    let url = authorize_url(
        &challenge,
        "state-value-0000001",
        "nonce-value-00000001",
        RP_REDIRECT,
    )
    .replace(&format!("client_id={RP_CLIENT}"), "client_id=ghost");
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(url)
                .header(header::COOKIE, cookie_header(&jar))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    mock.shutdown().await;
}

#[tokio::test]
async fn protocol_violations_redirect_with_error() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state.clone());
    register_client(&state, RP_CLIENT, RP_REDIRECT).await;
    let jar = login_via_google(&app, &mock, "/").await;
    let challenge = challenge_for(RP_VERIFIER);

    let run = |uri: String| {
        let app = app.clone();
        let jar = jar.clone();
        async move {
            let response = app
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .header(header::COOKIE, cookie_header(&jar))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            (
                response.status(),
                response
                    .headers()
                    .get(header::LOCATION)
                    .map(|v| v.to_str().unwrap().to_owned()),
            )
        }
    };

    // Missing state (T2: state must be present and bound by the RP).
    let (status, loc) = run(format!(
        "/authorize?response_type=code&client_id={RP_CLIENT}&redirect_uri={}&scope=openid&nonce=n-0000000000001&code_challenge={challenge}&code_challenge_method=S256",
        autq::util::percent_encode_component(RP_REDIRECT)
    )).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let loc = loc.unwrap();
    assert!(loc.contains("error=invalid_request"), "{loc}");
    assert!(
        query_param(&loc, "iss").is_none(),
        "error responses carry no code/iss"
    );

    // Missing nonce (D6).
    let (status, loc) = run(format!(
        "/authorize?response_type=code&client_id={RP_CLIENT}&redirect_uri={}&scope=openid&state=s-000000000000001&code_challenge={challenge}&code_challenge_method=S256",
        autq::util::percent_encode_component(RP_REDIRECT)
    )).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(loc.unwrap().contains("error=invalid_request"));

    // PKCE `plain` rejected (T1): method=plain is not S256.
    let (status, loc) = run(format!(
        "/authorize?response_type=code&client_id={RP_CLIENT}&redirect_uri={}&scope=openid&state=s-000000000000001&nonce=n-0000000000001&code_challenge=plainchallenge000000000000000000000000&code_challenge_method=plain",
        autq::util::percent_encode_component(RP_REDIRECT)
    )).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(loc.unwrap().contains("error=invalid_request"));

    // No challenge at all.
    let (status, loc) = run(format!(
        "/authorize?response_type=code&client_id={RP_CLIENT}&redirect_uri={}&scope=openid&state=s-000000000000001&nonce=n-0000000000001",
        autq::util::percent_encode_component(RP_REDIRECT)
    )).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(loc.unwrap().contains("error=invalid_request"));

    // Non-openid scope rejected.
    let (status, loc) = run(format!(
        "/authorize?response_type=code&client_id={RP_CLIENT}&redirect_uri={}&scope=email&state=s-000000000000001&nonce=n-0000000000001&code_challenge={challenge}&code_challenge_method=S256",
        autq::util::percent_encode_component(RP_REDIRECT)
    )).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(loc.unwrap().contains("error=invalid_scope"));

    mock.shutdown().await;
}

#[tokio::test]
async fn code_replay_is_rejected_and_audited() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state.clone());
    register_client(&state, RP_CLIENT, RP_REDIRECT).await;
    let jar = login_via_google(&app, &mock, "/").await;

    let challenge = challenge_for(RP_VERIFIER);
    let authorize = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(authorize_url(
                    &challenge,
                    "state-value-0000001",
                    "nonce-value-00000001",
                    RP_REDIRECT,
                ))
                .header(header::COOKIE, cookie_header(&jar))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let redirect = authorize
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let code = query_param(&redirect, "code").unwrap();

    let (first, _) = exchange_code(&app, &code, RP_VERIFIER).await;
    assert_eq!(first, StatusCode::OK);
    let (second, json) = exchange_code(&app, &code, RP_VERIFIER).await;
    assert_eq!(second, StatusCode::BAD_REQUEST);
    assert_eq!(
        json["error"], "invalid_grant",
        "replay rejected (T1/§4.9.13)"
    );

    let rows = autq::audit::recent(&state, 50).await.unwrap();
    assert!(rows
        .iter()
        .any(|r| r.action == "token.issue" && r.result == "denied"));

    mock.shutdown().await;
}

/// The single-use invariant under real interleaving (§4.9 item 13): two
/// exchanges race the same code and exactly one wins the atomic verdict
/// (audit 2026-11-15 L3 — the replay test above is sequential only).
#[tokio::test]
async fn concurrent_double_exchange_yields_exactly_one_token() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state.clone());
    register_client(&state, RP_CLIENT, RP_REDIRECT).await;
    let jar = login_via_google(&app, &mock, "/").await;

    let challenge = challenge_for(RP_VERIFIER);
    let authorize = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(authorize_url(
                    &challenge,
                    "state-value-0000001",
                    "nonce-value-00000001",
                    RP_REDIRECT,
                ))
                .header(header::COOKIE, cookie_header(&jar))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let code = query_param(
        authorize
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "code",
    )
    .unwrap();

    let (first, second) = tokio::join!(
        exchange_code(&app, &code, RP_VERIFIER),
        exchange_code(&app, &code, RP_VERIFIER),
    );
    let oks = [first.0, second.0]
        .into_iter()
        .filter(|s| *s == StatusCode::OK)
        .count();
    let denies = [first.0, second.0]
        .into_iter()
        .filter(|s| *s == StatusCode::BAD_REQUEST)
        .count();
    assert_eq!(oks, 1, "exactly one exchange issues a token");
    assert_eq!(denies, 1, "the loser is rejected");
    let loser = if first.0 == StatusCode::BAD_REQUEST {
        &first.1
    } else {
        &second.1
    };
    assert_eq!(loser["error"], "invalid_grant");

    mock.shutdown().await;
}

/// The consume verdict is atomic on BOTH state bits (audit 2026-11-15 L1):
/// a code whose TTL has lapsed fails the transactional UPDATE even though it
/// is not consumed — it stays unconsumed, so no token can be minted for it.
#[tokio::test]
async fn expired_code_fails_the_atomic_verdict() {
    support::tracing_init();
    let state = test_state_with_google(String::new()).await;

    let code_hash = "hash-expired-atomic-verdict";
    autq::store::codes::insert(
        &state.pool,
        &autq::store::codes::NewAuthCode {
            code_hash: code_hash.to_owned(),
            client_id: RP_CLIENT.to_owned(),
            redirect_uri: RP_REDIRECT.to_owned(),
            pkce_challenge: "unused-challenge".to_owned(),
            subject: "unused-subject".to_owned(),
            scope: "openid".to_owned(),
            nonce: None,
            auth_time: 0,
        },
        autq::util::time::now_unix() as i64,
    )
    .await
    .unwrap();
    // Backdate past the TTL: simulate the clock lapsing between the route's
    // fast-path read and the transaction.
    sqlx::query("UPDATE auth_codes SET expires_at = 0 WHERE code_hash = ?")
        .bind(code_hash)
        .execute(&state.pool)
        .await
        .unwrap();

    let mut tx = state.pool.begin().await.unwrap();
    let won =
        autq::store::codes::consume_in_tx(&mut tx, code_hash, autq::util::time::now_unix() as i64)
            .await
            .unwrap();
    drop(tx);

    assert!(!won, "expired code must lose the verdict");
    let (consumed,): (i64,) = sqlx::query_as("SELECT consumed FROM auth_codes WHERE code_hash = ?")
        .bind(code_hash)
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(consumed, 0, "the expired code is not burned");
}

#[tokio::test]
async fn wrong_pkce_verifier_rejected() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state.clone());
    register_client(&state, RP_CLIENT, RP_REDIRECT).await;
    let jar = login_via_google(&app, &mock, "/").await;

    let challenge = challenge_for(RP_VERIFIER);
    let authorize = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(authorize_url(
                    &challenge,
                    "state-value-0000001",
                    "nonce-value-00000001",
                    RP_REDIRECT,
                ))
                .header(header::COOKIE, cookie_header(&jar))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let code = query_param(
        authorize
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "code",
    )
    .unwrap();

    let (status, json) = exchange_code(
        &app,
        &code,
        "wrong-verifier-wrong-verifier-wrong-verifier-xxxx",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["error"], "invalid_grant");

    mock.shutdown().await;
}

#[tokio::test]
async fn expired_code_rejected() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state.clone());
    register_client(&state, RP_CLIENT, RP_REDIRECT).await;

    // Plant an already-expired code (TTL is 60s per T1).
    let (raw_code, code_hash) = autq::store::codes::generate();
    let old = autq::util::time::now_unix() as i64 - 3600;
    autq::store::codes::insert(
        &state.pool,
        &autq::store::codes::NewAuthCode {
            code_hash,
            client_id: RP_CLIENT.to_owned(),
            redirect_uri: RP_REDIRECT.to_owned(),
            pkce_challenge: challenge_for(RP_VERIFIER),
            subject: "01AAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            scope: "openid".to_owned(),
            nonce: Some("n".to_owned()),
            auth_time: old,
        },
        old,
    )
    .await
    .unwrap();

    let (status, json) = exchange_code(&app, &raw_code, RP_VERIFIER).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["error"], "invalid_grant");

    mock.shutdown().await;
}

#[tokio::test]
async fn auth_code_sweep_deletes_only_expired_codes() {
    support::tracing_init();
    let state = test_state_with_google(String::new()).await;

    let now = autq::util::time::now_unix() as i64;
    let (expired_raw, expired_hash) = autq::store::codes::generate();
    autq::store::codes::insert(
        &state.pool,
        &autq::store::codes::NewAuthCode {
            code_hash: expired_hash.clone(),
            client_id: RP_CLIENT.to_owned(),
            redirect_uri: RP_REDIRECT.to_owned(),
            pkce_challenge: challenge_for(RP_VERIFIER),
            subject: "01AAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            scope: "openid".to_owned(),
            nonce: None,
            auth_time: now,
        },
        now - 3600,
    )
    .await
    .unwrap();
    let (_live_raw, live_hash) = autq::store::codes::generate();
    autq::store::codes::insert(
        &state.pool,
        &autq::store::codes::NewAuthCode {
            code_hash: live_hash.clone(),
            client_id: RP_CLIENT.to_owned(),
            redirect_uri: RP_REDIRECT.to_owned(),
            pkce_challenge: challenge_for(RP_VERIFIER),
            subject: "01AAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            scope: "openid".to_owned(),
            nonce: None,
            auth_time: now,
        },
        now,
    )
    .await
    .unwrap();

    let deleted = autq::store::codes::delete_expired(&state.pool)
        .await
        .unwrap();
    assert_eq!(deleted, 1);
    let _ = expired_raw;
    // The expired code is gone; the live one survives the sweep.
    assert!(autq::store::codes::find(&state.pool, &expired_hash)
        .await
        .unwrap()
        .is_none());
    assert!(autq::store::codes::find(&state.pool, &live_hash)
        .await
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn tampered_token_fails_jwks_verification() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state.clone());
    register_client(&state, RP_CLIENT, RP_REDIRECT).await;
    let jar = login_via_google(&app, &mock, "/").await;
    let _ = &jar;

    let challenge = challenge_for(RP_VERIFIER);
    let authorize = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(authorize_url(
                    &challenge,
                    "state-value-0000001",
                    "nonce-value-00000001",
                    RP_REDIRECT,
                ))
                .header(header::COOKIE, cookie_header(&jar))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let code = query_param(
        authorize
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "code",
    )
    .unwrap();
    let (_, json) = exchange_code(&app, &code, RP_VERIFIER).await;
    let id_token = json["id_token"].as_str().unwrap();

    // Tamper: swap a character in the payload segment.
    let mut parts: Vec<&str> = id_token.split('.').collect();
    let payload = parts[1].to_owned();
    let flipped: String = payload
        .chars()
        .enumerate()
        .map(|(i, c)| {
            if i == 5 {
                if c == 'A' {
                    'B'
                } else {
                    'A'
                }
            } else {
                c
            }
        })
        .collect();
    parts[1] = &flipped;
    let tampered = parts.join(".");

    let jwks = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/jwks.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let jwks_json: serde_json::Value =
        serde_json::from_str(&body_string(jwks.into_body()).await).unwrap();
    let jwk: jsonwebtoken::jwk::Jwk = serde_json::from_value(jwks_json["keys"][0].clone()).unwrap();
    let validation = Validation::new(Algorithm::RS256);
    assert!(
        jsonwebtoken::decode::<serde_json::Value>(
            &tampered,
            &DecodingKey::from_jwk(&jwk).unwrap(),
            &validation,
        )
        .is_err(),
        "a tampered token must not verify"
    );

    mock.shutdown().await;
}

#[tokio::test]
async fn wrong_audience_is_rejected_by_verifier() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state.clone());
    register_client(&state, RP_CLIENT, RP_REDIRECT).await;
    let jar = login_via_google(&app, &mock, "/").await;

    let challenge = challenge_for(RP_VERIFIER);
    let authorize = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(authorize_url(
                    &challenge,
                    "state-value-0000001",
                    "nonce-value-00000001",
                    RP_REDIRECT,
                ))
                .header(header::COOKIE, cookie_header(&jar))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let code = query_param(
        authorize
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "code",
    )
    .unwrap();
    let (_, json) = exchange_code(&app, &code, RP_VERIFIER).await;
    let id_token = json["id_token"].as_str().unwrap();

    let jwks = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/jwks.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let jwks_json: serde_json::Value =
        serde_json::from_str(&body_string(jwks.into_body()).await).unwrap();
    let jwk: jsonwebtoken::jwk::Jwk = serde_json::from_value(jwks_json["keys"][0].clone()).unwrap();

    // A different RP validating this token (T5: token substitution).
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_audience(&["rumaq"]);
    assert!(
        jsonwebtoken::decode::<serde_json::Value>(
            id_token,
            &DecodingKey::from_jwk(&jwk).unwrap(),
            &validation,
        )
        .is_err(),
        "token for aud=bayiq must fail aud=rumaq verification"
    );

    mock.shutdown().await;
}

#[tokio::test]
async fn unauthenticated_authorize_reenters_after_login() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state.clone());
    register_client(&state, RP_CLIENT, RP_REDIRECT).await;
    let challenge = challenge_for(RP_VERIFIER);

    // No session: authorize must bounce to /login carrying the request.
    let authorize = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(authorize_url(
                    &challenge,
                    "state-value-0000001",
                    "nonce-value-00000001",
                    RP_REDIRECT,
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(authorize.status(), StatusCode::SEE_OTHER);
    let login_loc = authorize
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(login_loc.starts_with("/login?continue=%2Fauthorize%3F"));

    // After the Google round-trip with that continue target, the flow lands
    // back at /authorize — now authenticated — and completes with a code.
    let encoded_continue = query_param(&login_loc, "continue").unwrap();
    let jar = login_via_google(&app, &mock, &percent_decode(&encoded_continue)).await;
    let authorize = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(authorize_url(
                    &challenge,
                    "state-value-0000001",
                    "nonce-value-00000001",
                    RP_REDIRECT,
                ))
                .header(header::COOKIE, cookie_header(&jar))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(authorize.status(), StatusCode::SEE_OTHER);
    let redirect = authorize
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        redirect.starts_with(RP_REDIRECT),
        "flow completed post-login: {redirect}"
    );
    assert!(query_param(&redirect, "code").is_some());

    mock.shutdown().await;
}

/// `prompt=select_account` (§4.3 account switching) with an existing session:
/// the session is bypassed — not deleted — the browser is sent through the
/// Google chooser as identity B, and the post-callback re-entry (with `prompt`
/// stripped from the stored continue target) completes with a code for B.
/// The stripped target is what prevents a redirect loop.
#[tokio::test]
async fn select_account_bypasses_session_then_completes_without_loop() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start_switching().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state.clone());
    register_client(&state, RP_CLIENT, RP_REDIRECT).await;
    let challenge = challenge_for(RP_VERIFIER);

    // Sign in as identity A.
    let jar_a = login_via_google(&app, &mock, "/").await;
    let nonce = "test-nonce-value-000000001";

    // Authorize with prompt=select_account while holding session A: bounce to
    // /login (never straight to the RP), carrying prompt for the login leg.
    let authorize = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "{}&prompt=select_account",
                    authorize_url(&challenge, "rp-state-1234567890", nonce, RP_REDIRECT)
                ))
                .header(header::COOKIE, cookie_header(&jar_a))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(authorize.status(), StatusCode::SEE_OTHER);
    let login_loc = authorize
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        login_loc.starts_with("/login?continue=%2Fauthorize%3F"),
        "session bypass → login: {login_loc}"
    );
    assert!(
        login_loc.contains("prompt=select_account"),
        "login leg must reach the chooser: {login_loc}"
    );
    // The stored continue target has prompt stripped — the loop guard.
    let encoded_continue = query_param(&login_loc, "continue").unwrap();
    let continue_target = percent_decode(&encoded_continue);
    assert!(continue_target.starts_with("/authorize?"));
    assert!(
        !continue_target.contains("prompt"),
        "prompt must be stripped from the continue target: {continue_target}"
    );

    // The old session is NOT destroyed before Google succeeds.
    let home = app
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
    assert_eq!(home.status(), StatusCode::OK);
    let home_body = body_string(home.into_body()).await;
    assert!(home_body.contains("parent@example.com"), "{home_body}");

    // The login page hands the chooser prompt to the Google leg.
    let login_page = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&login_loc)
                .header(header::COOKIE, cookie_header(&jar_a))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_page.status(), StatusCode::OK);
    let login_body = body_string(login_page.into_body()).await;
    assert!(
        login_body.contains("prompt=select_account"),
        "login start link carries the prompt: {login_body}"
    );

    // Google round-trip (second mock hit → identity B), then re-enter
    // /authorize at the stripped target with the NEW session: it must issue
    // the code for B — not bounce back to /login again (no loop).
    let start_uri =
        format!("/login/google?lang=en&continue={encoded_continue}&prompt=select_account");
    let (callback, jar_b) = support::google_roundtrip(&app, &mock, &start_uri, jar_a, None).await;
    assert_eq!(
        callback
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        continue_target
    );
    let reentry = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&continue_target)
                .header(header::COOKIE, cookie_header(&jar_b))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reentry.status(), StatusCode::SEE_OTHER);
    let redirect = reentry
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        redirect.starts_with(RP_REDIRECT),
        "re-entry completes with a code (no redirect loop): {redirect}"
    );
    assert!(!redirect.contains("error="), "{redirect}");
    let code = query_param(&redirect, "code").expect("code in redirect");

    // The code speaks for identity B, not A: the AutQ ID token's email is B's
    // and its canonical sub maps to B's upstream Google subject.
    let (status, json) = exchange_code(&app, &code, RP_VERIFIER).await;
    assert_eq!(status, StatusCode::OK, "token exchange: {json}");
    let id_token = json["id_token"].as_str().expect("id_token present");
    let claims = unsafe_decode_unverified(id_token);
    assert_eq!(claims["email"], "child@example.com", "identity B: {claims}");
    let (sub_b,): (String,) = sqlx::query_as("SELECT sub FROM users WHERE google_subject = ?")
        .bind(&mock.subject_alt)
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(claims["sub"], sub_b, "canonical sub must belong to B");

    mock.shutdown().await;
}

/// Any prompt value other than `select_account` is a protocol violation:
/// rejected with the OAuth `invalid_request` error response at the validated
/// redirect URI (never a 400 oracle, never honored).
#[tokio::test]
async fn unsupported_prompt_value_redirects_invalid_request() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state.clone());
    register_client(&state, RP_CLIENT, RP_REDIRECT).await;
    let jar = login_via_google(&app, &mock, "/").await;
    let challenge = challenge_for(RP_VERIFIER);

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "{}&prompt=login",
                    authorize_url(
                        &challenge,
                        "rp-state-1234567890",
                        "test-nonce-value-000000001",
                        RP_REDIRECT
                    )
                ))
                .header(header::COOKIE, cookie_header(&jar))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let redirect = response
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(redirect.starts_with(RP_REDIRECT), "{redirect}");
    assert_eq!(
        query_param(&redirect, "error"),
        Some("invalid_request".to_owned())
    );
    assert!(query_param(&redirect, "code").is_none(), "no code on error");

    mock.shutdown().await;
}

/// Decode an ID token payload WITHOUT signature verification — test-only
/// claim inspection (signature validity is covered by the JWKS tests).
fn unsafe_decode_unverified(token: &str) -> serde_json::Value {
    use base64::Engine;
    let payload = token.split('.').nth(1).expect("JWT payload segment");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("payload is base64url");
    serde_json::from_slice(&bytes).expect("payload is JSON")
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(byte) = u8::from_str_radix(&value[i + 1..i + 3], 16) {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
