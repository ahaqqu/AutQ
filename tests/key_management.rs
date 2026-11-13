//! A5 acceptance: key management — keygen, `kid` rotation with overlap,
//! JWKS versioning + ETag revalidation, newest-key signing, and the audit
//! trail of key lifecycle events (§4.4).

#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]

mod support;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use tower::ServiceExt;

use support::{body_string, cookie_header, login_via_google, register_client, test_state_keyring};

/// RSA keygen is exercised at the 1024-bit floor in tests; production keys
/// are 2048+ (runbook default).
const TEST_BITS: usize = 1024;

#[test]
fn keygen_produces_a_working_signing_key() {
    let pem = autq::oidc::keys::generate_pkcs8_pem(TEST_BITS).unwrap();
    let key = autq::oidc::keys::SigningKey::from_pkcs8_pem(&pem).unwrap();
    assert_eq!(key.kid().len(), 43, "RFC 7638 thumbprint kid");
    assert!(key.public_jwk().is_supported());

    // Sign + verify roundtrip through the public JWK only.
    let (token, ttl) = autq::oidc::token::mint_id_token(
        &key,
        autq::oidc::token::MintParams {
            issuer: "https://autq.test",
            client_id: "bayiq",
            subject: "01AAAAAAAAAAAAAAAAAAAAAAAAAA",
            email: "parent@example.com",
            email_verified: true,
            name: None,
            picture: None,
            nonce: Some("nonce-000000000000001"),
            auth_time: 0,
        },
    )
    .unwrap();
    assert_eq!(
        jsonwebtoken::decode_header(&token).unwrap().kid,
        Some(key.kid().to_owned())
    );
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&["https://autq.test"]);
    validation.set_audience(&["bayiq"]);
    validation.validate_exp = false; // exp vs now is clock-relative; claims checked directly
    let claims = jsonwebtoken::decode::<serde_json::Value>(
        &token,
        &DecodingKey::from_jwk(key.public_jwk()).unwrap(),
        &validation,
    )
    .unwrap()
    .claims;
    // exp claim = iat + the TTL (the value served as `expires_in`).
    assert_eq!(claims["exp"], claims["iat"].as_u64().unwrap() + ttl);
    let _ = support::hex(&[0u8]); // touch helper to silence dead-code in some builds
}

#[tokio::test]
async fn rotation_overlap_serves_both_kids_and_signs_with_newest() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;

    // "Old" key (fixture) + "new" key generated for the rotation; the new
    // file sorts last, so it becomes the signing key.
    let new_pem = autq::oidc::keys::generate_pkcs8_pem(TEST_BITS).unwrap();
    let old = autq::oidc::keys::SigningKey::from_pkcs8_pem(support::SIGNING_KEY_PEM).unwrap();
    let new = autq::oidc::keys::SigningKey::from_pkcs8_pem(&new_pem).unwrap();

    let state =
        test_state_keyring(&mock.base_url, None, &[support::SIGNING_KEY_PEM, &new_pem]).await;
    let app = support::test_router(state.clone());
    register_client(&state, "bayiq", "https://bayiq.test/auth/callback").await;

    // The store records both publications in order; keyring reordered oldest→newest.
    let events = autq::store::oidc_keys::sync(&state.pool, state.config.keyring.keys())
        .await
        .unwrap();
    assert_eq!(events.len(), 2);
    let order = autq::store::oidc_keys::order_oldest_first(&state.pool)
        .await
        .unwrap();
    assert_eq!(order[0], old.kid(), "fixture key published first");
    assert_eq!(order[1], new.kid());

    // Login + authorize → the ID token must carry the NEWEST kid.
    let jar = login_via_google(&app, &mock, "/").await;
    let verifier = "rotation-verifier-rotation-verifier-rotation-ver-01";
    let challenge = autq::util::b64url_encode(&sha256(verifier));
    let authorize = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/authorize?response_type=code&client_id=bayiq&redirect_uri={}&\
                     scope=openid&state=state-value-0000001&nonce=nonce-value-0000001&\
                     code_challenge={challenge}&code_challenge_method=S256",
                    autq::util::percent_encode_component("https://bayiq.test/auth/callback"),
                ))
                .header(header::COOKIE, cookie_header(&jar))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let code = {
        let loc = authorize
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        support::query_param(&loc, "code").unwrap()
    };
    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}&client_id=bayiq&code_verifier={verifier}",
        autq::util::percent_encode_component("https://bayiq.test/auth/callback"),
    );
    let token_response = app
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
    assert_eq!(token_response.status(), StatusCode::OK);
    let json: serde_json::Value =
        serde_json::from_str(&body_string(token_response.into_body()).await).unwrap();
    let id_token = json["id_token"].as_str().unwrap();
    assert_eq!(
        jsonwebtoken::decode_header(id_token).unwrap().kid,
        Some(new.kid().to_owned()),
        "new tokens are signed with the newest key (§4.4)"
    );

    // JWKS serves BOTH kids during the overlap window.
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
    let kids: Vec<&str> = jwks_json["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kid"].as_str().unwrap())
        .collect();
    assert!(
        kids.contains(&old.kid()),
        "old key still served during overlap"
    );
    assert!(kids.contains(&new.kid()), "new key published");

    // And the token verifies against the JWKS entry for its kid.
    let jwk: jsonwebtoken::jwk::Jwk = jwks_json["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["kid"] == new.kid())
        .map(|k| serde_json::from_value(k.clone()).unwrap())
        .unwrap();
    // Signature + lifetime verification against the JWKS entry (aud matching
    // is the RP's own pin and is covered by the dedicated wrong-aud test).
    let mut validation = Validation::new(Algorithm::RS256);
    validation.validate_aud = false;
    if let Err(err) = jsonwebtoken::decode::<serde_json::Value>(
        id_token,
        &DecodingKey::from_jwk(&jwk).unwrap(),
        &validation,
    ) {
        panic!("decode with jwks entry failed: {err:?}");
    }

    mock.shutdown().await;
}

#[tokio::test]
async fn jwks_etag_revalidates() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_keyring(&mock.base_url, None, &[support::SIGNING_KEY_PEM]).await;
    let app = support::test_router(state);

    let first = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/jwks.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let etag = first
        .headers()
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(etag.starts_with('"'), "strong validator");
    assert_eq!(
        first.headers().get(header::CACHE_CONTROL).unwrap(),
        "public, max-age=900"
    );

    let revalidated = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/jwks.json")
                .header(header::IF_NONE_MATCH, &etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revalidated.status(), StatusCode::NOT_MODIFIED);

    mock.shutdown().await;
}

#[tokio::test]
async fn store_sync_retires_missing_keys_and_orders_publication() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_keyring(&mock.base_url, None, &[support::SIGNING_KEY_PEM]).await;

    let new_pem = autq::oidc::keys::generate_pkcs8_pem(TEST_BITS).unwrap();
    let old = autq::oidc::keys::SigningKey::from_pkcs8_pem(support::SIGNING_KEY_PEM).unwrap();
    let new = autq::oidc::keys::SigningKey::from_pkcs8_pem(&new_pem).unwrap();

    // Boot 1: old key only.
    let ring = autq::oidc::keys::Keyring::single(support::SIGNING_KEY_PEM).unwrap();
    let events = autq::store::oidc_keys::sync(&state.pool, ring.keys())
        .await
        .unwrap();
    assert_eq!(events.len(), 1);

    // Boot 2: rotation — both keys present.
    let ring = autq::oidc::keys::Keyring::from_pems(&[support::SIGNING_KEY_PEM, &new_pem]).unwrap();
    let events = autq::store::oidc_keys::sync(&state.pool, ring.keys())
        .await
        .unwrap();
    assert_eq!(events.len(), 1, "only the new key is an event");
    assert!(matches!(
        events[0].kind,
        autq::store::oidc_keys::KeyEventKind::Added
    ));
    assert_eq!(events[0].kid, new.kid());

    // Boot 3: old key file removed → retired, stamped once.
    let ring = autq::oidc::keys::Keyring::single(&new_pem).unwrap();
    let events = autq::store::oidc_keys::sync(&state.pool, ring.keys())
        .await
        .unwrap();
    assert_eq!(events.len(), 1);
    assert!(matches!(
        events[0].kind,
        autq::store::oidc_keys::KeyEventKind::Retired
    ));
    assert_eq!(events[0].kid, old.kid());
    let (retired_at,): (Option<String>,) =
        sqlx::query_as("SELECT retired_at FROM oidc_keys WHERE kid = ?")
            .bind(old.kid())
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert!(retired_at.is_some(), "retirement stamped");

    // Boot 4: the retired key file reappears → re-added, stamp cleared,
    // audited as its own lifecycle event.
    let ring = autq::oidc::keys::Keyring::from_pems(&[&new_pem, support::SIGNING_KEY_PEM]).unwrap();
    let events = autq::store::oidc_keys::sync(&state.pool, ring.keys())
        .await
        .unwrap();
    assert_eq!(events.len(), 1, "only the re-add is an event");
    assert!(matches!(
        events[0].kind,
        autq::store::oidc_keys::KeyEventKind::ReAdded
    ));
    assert_eq!(events[0].kid, old.kid());
    let (retired_at,): (Option<String>,) =
        sqlx::query_as("SELECT retired_at FROM oidc_keys WHERE kid = ?")
            .bind(old.kid())
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert!(retired_at.is_none(), "retirement cleared on re-add");

    // Publication order: oldest → newest.
    let order = autq::store::oidc_keys::order_oldest_first(&state.pool)
        .await
        .unwrap();
    assert_eq!(order, vec![old.kid().to_owned(), new.kid().to_owned()]);

    mock.shutdown().await;
}

#[test]
fn keyring_orders_by_publication_and_signs_with_newest() {
    let old = support::SIGNING_KEY_PEM;
    let new_pem = autq::oidc::keys::generate_pkcs8_pem(TEST_BITS).unwrap();
    let old_kid = autq::oidc::keys::SigningKey::from_pkcs8_pem(old)
        .unwrap()
        .kid()
        .to_owned();
    let new_kid = autq::oidc::keys::SigningKey::from_pkcs8_pem(&new_pem)
        .unwrap()
        .kid()
        .to_owned();

    let mut ring = autq::oidc::keys::Keyring::from_pems(&[old, &new_pem]).unwrap();
    ring.order_by(&[old_kid.clone(), new_kid.clone()]);
    assert_eq!(ring.signing().unwrap().kid(), new_kid, "newest signs");

    // A pathological publication order still reorders deterministically.
    ring.order_by(&[new_kid.clone(), old_kid.clone()]);
    assert_eq!(ring.signing().unwrap().kid(), old_kid);
}

fn sha256(data: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = <Sha256 as sha2::Digest>::new();
    hasher.update(data.as_bytes());
    hasher.finalize().into()
}
