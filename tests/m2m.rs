//! A6 acceptance: m2m `client_credentials` — `private_key_jwt` preferred
//! (D14), `client_secret_basic` fallback, audience-scoped ≤ 15 min access
//! tokens verified against the published JWKS, revocation semantics (§4.7).

#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]

mod support;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use base64::Engine;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use p256::ecdsa::SigningKey;
use p256::pkcs8::EncodePrivateKey;
use rand_core::{OsRng, RngCore};
use serde::Serialize;
use tower::ServiceExt;

use support::{body_string, test_state_full};

const ISSUER: &str = "https://autq.test";
const ADMIN_TOKEN: &str = "synthetic-admin-token-0123456789abcdef";

/// ES256 key pair for `private_key_jwt` fixtures.
struct ClientKeys {
    public_jwk: serde_json::Value,
    encoding: EncodingKey,
}

fn new_client_keys() -> ClientKeys {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let signing = SigningKey::from_slice(&seed).unwrap();
    let private_pem = signing
        .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
        .unwrap()
        .to_string();
    let encoding = EncodingKey::from_ec_pem(private_pem.as_bytes()).unwrap();
    let point = signing.verifying_key().to_encoded_point(false);
    let public_jwk = serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "kid": "client-test-key-1",
        "alg": "ES256",
        "x": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&point.as_bytes()[1..33]),
        "y": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&point.as_bytes()[33..65]),
    });
    let _ = private_pem; // only the public half + encoding are needed here
    ClientKeys {
        public_jwk,
        encoding,
    }
}

#[derive(Serialize)]
struct AssertionClaims<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: Vec<&'a str>,
    exp: u64,
    iat: u64,
    jti: String,
}

fn mint_assertion(keys: &ClientKeys, client_id: &str, exp_offset: i64) -> String {
    let now = autq::oidc::token::now_unix() as i64;
    let claims = AssertionClaims {
        iss: client_id,
        sub: client_id,
        aud: vec![ISSUER],
        exp: (now + exp_offset) as u64,
        iat: now as u64,
        jti: autq::util::b64url_encode(&autq::util::random_bytes(12)),
    };
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some("client-test-key-1".to_owned());
    jsonwebtoken::encode(&header, &claims, &keys.encoding).unwrap()
}

/// `iat` omitted entirely (audit 2026-11-15 L4): the lifetime guard must not
/// silently pass it — otherwise an assertion with a far-out `exp` and no
/// `iat` is bounded by `exp` alone, not by the ≤ 1 h window.
#[derive(Serialize)]
struct AssertionClaimsNoIat<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: Vec<&'a str>,
    exp: u64,
    jti: String,
}

fn mint_assertion_without_iat(keys: &ClientKeys, client_id: &str, exp_offset: i64) -> String {
    let now = autq::oidc::token::now_unix() as i64;
    let claims = AssertionClaimsNoIat {
        iss: client_id,
        sub: client_id,
        aud: vec![ISSUER],
        exp: (now + exp_offset) as u64,
        jti: autq::util::b64url_encode(&autq::util::random_bytes(12)),
    };
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some("client-test-key-1".to_owned());
    jsonwebtoken::encode(&header, &claims, &keys.encoding).unwrap()
}

async fn register_service_client(
    app: &axum::Router,
    client_id: &str,
    audiences: &[&str],
    scopes: &[&str],
    public_jwk: Option<serde_json::Value>,
) -> Option<String> {
    let body = serde_json::json!({
        "client_id": client_id,
        "kind": "service",
        "scopes": scopes,
        "audiences": audiences,
        "public_jwk": public_jwk,
    });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/admin/clients")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let json: serde_json::Value =
        serde_json::from_str(&body_string(response.into_body()).await).unwrap();
    json["client_secret"].as_str().map(str::to_owned)
}

async fn token_request(
    app: &axum::Router,
    basic: Option<&str>,
    body: &str,
) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(basic) = basic {
        builder = builder.header(header::AUTHORIZATION, format!("Basic {basic}"));
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::from(body.to_owned())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let json: serde_json::Value =
        serde_json::from_str(&body_string(response.into_body()).await).unwrap_or_default();
    (status, json)
}

fn basic_auth(client_id: &str, secret: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{secret}"))
}

#[tokio::test]
async fn basic_secret_path_issues_audience_scoped_token() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_full(&mock.base_url, Some(ADMIN_TOKEN)).await;
    let app = support::test_router(state.clone());

    let secret = register_service_client(
        &app,
        "rumaq-pipeline",
        &["rumaq-api"],
        &["ingest:prices"],
        None,
    )
    .await
    .expect("service secret shown once");

    let (status, json) = token_request(
        &app,
        Some(&basic_auth("rumaq-pipeline", &secret)),
        "grant_type=client_credentials&audience=rumaq-api&scope=ingest:prices",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["token_type"], "Bearer");
    let ttl = json["expires_in"].as_u64().unwrap();
    assert_eq!(ttl, 900, "≤ 15 min (§4.4)");
    assert_eq!(json["scope"], "ingest:prices");

    // Verify the access token locally against the PUBLISHED JWKS (§4.7 step 3).
    let access_token = json["access_token"].as_str().unwrap();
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
    let kid = jsonwebtoken::decode_header(access_token)
        .unwrap()
        .kid
        .unwrap();
    let jwk: jsonwebtoken::jwk::Jwk = jwks_json["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["kid"] == kid.as_str())
        .map(|k| serde_json::from_value(k.clone()).unwrap())
        .expect("token kid in JWKS");
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[ISSUER]);
    validation.validate_aud = false; // aud shape (array) checked via claims below
    let claims = jsonwebtoken::decode::<serde_json::Value>(
        access_token,
        &DecodingKey::from_jwk(&jwk).unwrap(),
        &validation,
    )
    .unwrap()
    .claims;
    assert_eq!(claims["sub"], "rumaq-pipeline", "service identity (§4.7)");
    assert_eq!(claims["aud"][0], "rumaq-api");
    assert_eq!(claims["scope"], "ingest:prices");

    // Audit.
    let rows = autq::audit::recent(&state, 50).await.unwrap();
    assert!(rows
        .iter()
        .any(|r| r.action == "token.m2m" && r.result == "ok"));

    mock.shutdown().await;
}

#[tokio::test]
async fn private_key_jwt_is_the_preferred_path() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_full(&mock.base_url, Some(ADMIN_TOKEN)).await;
    let app = support::test_router(state.clone());

    let keys = new_client_keys();
    register_service_client(
        &app,
        "dokumenq-svc",
        &["dokumenq-v1"],
        &["doc:read"],
        Some(keys.public_jwk.clone()),
    )
    .await;

    let assertion = mint_assertion(&keys, "dokumenq-svc", 600);
    let body = format!(
        "grant_type=client_credentials&audience=dokumenq-v1&scope=doc:read&\
         client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer&\
         client_assertion={assertion}"
    );
    let (status, json) = token_request(&app, None, &body).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert!(json["access_token"].as_str().is_some());
    assert!(
        json.get("refresh_token").is_none(),
        "no refresh tokens (§4.11)"
    );

    mock.shutdown().await;
}

#[tokio::test]
async fn bad_assertions_fail_closed() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_full(&mock.base_url, Some(ADMIN_TOKEN)).await;
    let app = support::test_router(state.clone());

    let keys = new_client_keys();
    register_service_client(
        &app,
        "dokumenq-svc",
        &["dokumenq-v1"],
        &["doc:read"],
        Some(keys.public_jwk.clone()),
    )
    .await;

    let assertion_body = |assertion: &str| {
        format!(
            "grant_type=client_credentials&audience=dokumenq-v1&\
             client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer&\
             client_assertion={assertion}"
        )
    };

    // Signed by the WRONG key.
    let wrong = new_client_keys();
    let (status, _) = token_request(
        &app,
        None,
        &assertion_body(&mint_assertion(&wrong, "dokumenq-svc", 600)),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Expired assertion.
    let (status, _) = token_request(
        &app,
        None,
        &assertion_body(&mint_assertion(&keys, "dokumenq-svc", -120)),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // iss != registered client (identity substitution).
    let (status, _) = token_request(
        &app,
        None,
        &assertion_body(&mint_assertion(&keys, "ghost-svc", 600)),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // `iat` missing with a valid-window `exp` — required claim (L4): the
    // lifetime guard has no arithmetic to do, so the assertion must fail.
    let (status, _) = token_request(
        &app,
        None,
        &assertion_body(&mint_assertion_without_iat(&keys, "dokumenq-svc", 600)),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Audit carries the denials.
    let rows = autq::audit::recent(&state, 50).await.unwrap();
    assert_eq!(
        rows.iter()
            .filter(|r| r.action == "token.m2m" && r.result == "denied")
            .count(),
        4
    );

    mock.shutdown().await;
}

#[tokio::test]
async fn wrong_secret_and_rp_clients_are_rejected() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_full(&mock.base_url, Some(ADMIN_TOKEN)).await;
    let app = support::test_router(state.clone());
    support::register_client(&state, "bayiq", "https://bayiq.test/auth/callback").await;

    let secret = register_service_client(
        &app,
        "rumaq-pipeline",
        &["rumaq-api"],
        &["ingest:prices"],
        None,
    )
    .await
    .unwrap();

    // Wrong secret.
    let (status, json) = token_request(
        &app,
        Some(&basic_auth("rumaq-pipeline", "not-the-secret")),
        "grant_type=client_credentials&audience=rumaq-api",
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(json["error"], "invalid_client");

    // An RP client cannot use client_credentials (non-interactive profile).
    let (status, json) = token_request(
        &app,
        Some(&basic_auth("bayiq", &secret)),
        "grant_type=client_credentials&audience=rumaq-api",
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(json["error"], "invalid_client");

    mock.shutdown().await;
}

#[tokio::test]
async fn unregistered_audience_is_invalid_target() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_full(&mock.base_url, Some(ADMIN_TOKEN)).await;
    let app = support::test_router(state.clone());

    let secret = register_service_client(
        &app,
        "rumaq-pipeline",
        &["rumaq-api"],
        &["ingest:prices"],
        None,
    )
    .await
    .unwrap();

    let (status, json) = token_request(
        &app,
        Some(&basic_auth("rumaq-pipeline", &secret)),
        "grant_type=client_credentials&audience=kajianq-api",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        json["error"], "invalid_target",
        "unregistered aud is refused (§4.4)"
    );

    // Scope narrowing: unregistered scopes silently dropped, registered kept.
    let (status, json) = token_request(
        &app,
        Some(&basic_auth("rumaq-pipeline", &secret)),
        "grant_type=client_credentials&audience=rumaq-api&scope=ingest:prices admin:all",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["scope"], "ingest:prices");

    mock.shutdown().await;
}

#[tokio::test]
async fn revoked_service_client_cannot_mint() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_full(&mock.base_url, Some(ADMIN_TOKEN)).await;
    let app = support::test_router(state.clone());

    let secret = register_service_client(
        &app,
        "rumaq-pipeline",
        &["rumaq-api"],
        &["ingest:prices"],
        None,
    )
    .await
    .unwrap();
    let (before, _) = token_request(
        &app,
        Some(&basic_auth("rumaq-pipeline", &secret)),
        "grant_type=client_credentials&audience=rumaq-api",
    )
    .await;
    assert_eq!(before, StatusCode::OK);

    // Revoke via the sealed admin path (§4.7 item 4: tokens die within TTL).
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/admin/clients/revoke")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
                .body(Body::from(
                    serde_json::json!({ "client_id": "rumaq-pipeline" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let (after, json) = token_request(
        &app,
        Some(&basic_auth("rumaq-pipeline", &secret)),
        "grant_type=client_credentials&audience=rumaq-api",
    )
    .await;
    assert_eq!(after, StatusCode::UNAUTHORIZED);
    assert_eq!(json["error"], "invalid_client");

    mock.shutdown().await;
}

#[tokio::test]
async fn authcode_grant_rejects_client_authentication() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_full(&mock.base_url, Some(ADMIN_TOKEN)).await;
    let app = support::test_router(state.clone());

    // The authorization_code grant is public-client only (§4.3): a Basic
    // header is a credential leak in the making — reject it outright
    // instead of silently ignoring it.
    let (status, json) = token_request(
        &app,
        Some(&basic_auth("bayiq", "some-secret")),
        "grant_type=authorization_code&code=x&client_id=bayiq&code_verifier=y",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["error"], "invalid_request");
    assert_eq!(
        json["error_description"],
        "public clients must not authenticate"
    );

    mock.shutdown().await;
}
