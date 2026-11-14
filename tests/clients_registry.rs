//! A4 acceptance: client registry — rp/service registration, sealed admin
//! path (token + loopback discipline), secret hashing at rest, revocation,
//! and the per-app grant kill switch.

#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]

mod support;

use std::net::SocketAddr;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use tower::ServiceExt;

use support::{
    body_string, cookie_header, login_via_google, register_client, test_state_full,
    test_state_with_google,
};

const ADMIN_TOKEN: &str = "synthetic-admin-token-0123456789abcdef";
const RP_CLIENT: &str = "bayiq";
const RP_REDIRECT: &str = "https://bayiq.test/auth/callback";

fn admin_request(
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<serde_json::Value>,
    extra_headers: &[(&str, &str)],
) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    for (name, value) in extra_headers {
        builder = builder.header(*name, *value);
    }
    builder
        .body(Body::from(body.map(|b| b.to_string()).unwrap_or_default()))
        .unwrap()
}

#[tokio::test]
async fn admin_surface_is_shut_without_token() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state);

    let response = app
        .oneshot(admin_request(
            "POST",
            "/internal/admin/clients",
            Some("whatever"),
            Some(serde_json::json!({ "client_id": "x", "kind": "rp" })),
            &[],
        ))
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::NOT_FOUND,
        "unconfigured = shut"
    );
    mock.shutdown().await;
}

#[tokio::test]
async fn register_list_and_hash_at_rest() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_full(&mock.base_url, Some(ADMIN_TOKEN)).await;
    let app = support::test_router(state.clone());

    // RP registration.
    let response = app
        .clone()
        .oneshot(admin_request(
            "POST",
            "/internal/admin/clients",
            Some(ADMIN_TOKEN),
            Some(serde_json::json!({
                "client_id": RP_CLIENT,
                "kind": "rp",
                "redirect_uris": [RP_REDIRECT],
            })),
            &[],
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let created: serde_json::Value =
        serde_json::from_str(&body_string(response.into_body()).await).unwrap();
    assert_eq!(
        created["client_secret"],
        serde_json::Value::Null,
        "rp clients take no secret"
    );

    // Service client registration: secret shown exactly once, stored hashed.
    let response = app
        .clone()
        .oneshot(admin_request(
            "POST",
            "/internal/admin/clients",
            Some(ADMIN_TOKEN),
            Some(serde_json::json!({
                "client_id": "rumaq-pipeline",
                "kind": "service",
                "scopes": [],
                "audiences": ["rumaq-api"],
            })),
            &[],
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let created: serde_json::Value =
        serde_json::from_str(&body_string(response.into_body()).await).unwrap();
    let secret = created["client_secret"]
        .as_str()
        .expect("service secret shown once");
    assert!(secret.len() >= 40, "high-entropy token (§2.3 discipline)");

    // At rest: only the hash is stored; the plaintext must not appear.
    let (stored_hash,): (Option<String>,) =
        sqlx::query_as("SELECT secret_hash FROM clients WHERE client_id = 'rumaq-pipeline'")
            .fetch_one(&state.pool)
            .await
            .unwrap();
    let stored_hash = stored_hash.expect("service client has a hash");
    assert_eq!(stored_hash, autq::store::clients::secret_hash_of(secret));
    assert_ne!(stored_hash, secret);

    // Listing shows metadata, never hashes.
    let response = app
        .clone()
        .oneshot(admin_request(
            "GET",
            "/internal/admin/clients",
            Some(ADMIN_TOKEN),
            None,
            &[],
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let listing = body_string(response.into_body()).await;
    assert!(listing.contains(RP_CLIENT));
    assert!(listing.contains("rumaq-pipeline"));
    assert!(
        !listing.contains(&stored_hash),
        "hashes never leave the registry"
    );
    assert!(
        !listing.contains(secret),
        "secrets never leave the registry"
    );

    // Audit: registration recorded.
    let rows = autq::audit::recent(&state, 50).await.unwrap();
    assert!(rows.iter().any(|r| r.action == "admin.client.register"));

    mock.shutdown().await;
}

#[tokio::test]
async fn bad_token_and_forwarded_ip_are_denied_and_audited() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_full(&mock.base_url, Some(ADMIN_TOKEN)).await;
    let app = support::test_router(state.clone());
    register_client(&state, RP_CLIENT, RP_REDIRECT).await;

    let response = app
        .clone()
        .oneshot(admin_request(
            "GET",
            "/internal/admin/clients",
            Some("wrong-token"),
            None,
            &[],
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // A forwarded-client header means the call transited a proxy: deny.
    let response = app
        .clone()
        .oneshot(admin_request(
            "GET",
            "/internal/admin/clients",
            Some(ADMIN_TOKEN),
            None,
            &[("x-forwarded-for", "203.0.113.9")],
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let rows = autq::audit::recent(&state, 50).await.unwrap();
    assert!(rows
        .iter()
        .any(|r| r.action == "admin.access" && r.result == "denied"));

    mock.shutdown().await;
}

#[tokio::test]
async fn non_loopback_peer_is_denied_and_audited() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_full(&mock.base_url, Some(ADMIN_TOKEN)).await;
    let app = support::test_router(state.clone());
    register_client(&state, RP_CLIENT, RP_REDIRECT).await;

    // Socket peer on a public interface: the sealed path must refuse the
    // call even with a valid token (loopback discipline, §4.6).
    let mut request = admin_request(
        "GET",
        "/internal/admin/clients",
        Some(ADMIN_TOKEN),
        None,
        &[],
    );
    request
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(SocketAddr::from((
            [203, 0, 113, 9],
            443,
        ))));
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // The same call from a loopback peer passes the guard.
    let mut request = admin_request(
        "GET",
        "/internal/admin/clients",
        Some(ADMIN_TOKEN),
        None,
        &[],
    );
    request
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(SocketAddr::from((
            [127, 0, 0, 1],
            9999,
        ))));
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let rows = autq::audit::recent(&state, 50).await.unwrap();
    assert!(rows
        .iter()
        .any(|r| r.action == "admin.access" && r.result == "denied"));

    mock.shutdown().await;
}

#[tokio::test]
async fn duplicate_registration_conflicts() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_full(&mock.base_url, Some(ADMIN_TOKEN)).await;
    let app = support::test_router(state.clone());
    register_client(&state, RP_CLIENT, RP_REDIRECT).await;

    let response = app
        .clone()
        .oneshot(admin_request(
            "POST",
            "/internal/admin/clients",
            Some(ADMIN_TOKEN),
            Some(serde_json::json!({
                "client_id": RP_CLIENT,
                "kind": "rp",
                "redirect_uris": [RP_REDIRECT],
            })),
            &[],
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);

    mock.shutdown().await;
}

#[tokio::test]
async fn revocation_disables_the_client_everywhere() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_full(&mock.base_url, Some(ADMIN_TOKEN)).await;
    let app = support::test_router(state.clone());
    register_client(&state, RP_CLIENT, RP_REDIRECT).await;

    let jar = login_via_google(&app, &mock, "/").await;
    let authorize_ok = |app: &axum::Router, jar: &[(String, String)]| {
        let app = app.clone();
        let jar = jar.to_vec();
        async move {
            let challenge = autq::util::b64url_encode(&sha256(RP_VERIFIER));
            app.oneshot(
                Request::builder()
                    .uri(format!(
                        "/authorize?response_type=code&client_id={RP_CLIENT}&redirect_uri={}&\
                         scope=openid&state=state-value-0000001&nonce=nonce-value-0000001&\
                         code_challenge={challenge}&code_challenge_method=S256",
                        autq::util::percent_encode_component(RP_REDIRECT),
                    ))
                    .header(header::COOKIE, cookie_header(&jar))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
        }
    };

    let before = authorize_ok(&app, &jar).await;
    assert_eq!(before.status(), StatusCode::SEE_OTHER);

    // Revoke via the sealed path.
    let response = app
        .clone()
        .oneshot(admin_request(
            "POST",
            "/internal/admin/clients/revoke",
            Some(ADMIN_TOKEN),
            Some(serde_json::json!({ "client_id": RP_CLIENT })),
            &[],
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // Now the client is dead to /authorize — indistinguishable from unknown.
    let after = authorize_ok(&app, &jar).await;
    if after.status() != StatusCode::BAD_REQUEST {
        let loc = after
            .headers()
            .get(header::LOCATION)
            .map(|v| v.to_str().unwrap().to_owned());
        panic!("expected 400, got {} loc={loc:?}", after.status());
    }
    assert_eq!(after.status(), StatusCode::BAD_REQUEST);

    // Audit: revocation recorded.
    let rows = autq::audit::recent(&state, 50).await.unwrap();
    assert!(rows
        .iter()
        .any(|r| r.action == "admin.client.revoke" && r.result == "ok"));

    mock.shutdown().await;
}

#[tokio::test]
async fn grant_kill_switch_blocks_authorize_for_one_subject() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_full(&mock.base_url, Some(ADMIN_TOKEN)).await;
    let app = support::test_router(state.clone());
    register_client(&state, RP_CLIENT, RP_REDIRECT).await;

    let jar = login_via_google(&app, &mock, "/").await;
    let (sub,): (String,) = sqlx::query_as("SELECT sub FROM users")
        .fetch_one(&state.pool)
        .await
        .unwrap();

    // Flip the kill switch for this subject+app.
    let response = app
        .clone()
        .oneshot(admin_request(
            "POST",
            "/internal/admin/grants",
            Some(ADMIN_TOKEN),
            Some(serde_json::json!({ "subject": sub, "client_id": RP_CLIENT, "status": "denied" })),
            &[],
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let challenge = autq::util::b64url_encode(&sha256(RP_VERIFIER));
    let authorize = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/authorize?response_type=code&client_id={RP_CLIENT}&redirect_uri={}&\
                     scope=openid&state=state-value-0000001&nonce=nonce-value-0000001&\
                     code_challenge={challenge}&code_challenge_method=S256",
                    autq::util::percent_encode_component(RP_REDIRECT),
                ))
                .header(header::COOKIE, cookie_header(&jar))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(authorize.status(), StatusCode::SEE_OTHER);
    let loc = authorize
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        loc.contains("error=access_denied"),
        "kill switch denies: {loc}"
    );
    assert!(loc.contains(&format!("client_id={RP_CLIENT}")) || loc.starts_with(RP_REDIRECT));

    // Audit trail carries the denial.
    let rows = autq::audit::recent(&state, 50).await.unwrap();
    assert!(rows
        .iter()
        .any(|r| r.action == "authorize.grant" && r.result == "denied"));

    mock.shutdown().await;
}

/// Migration 0011 added the CHECK: any status outside {'allow','denied'} is
/// refused by the schema itself, not just by the admin writer — the bug
/// class behind the kill switch (audit 2026-11-15 L5) is unrepresentable at
/// rest (L5's runtime half, `status = 'allow'`, is enforced in grants.rs).
#[tokio::test]
async fn foreign_grant_status_is_unrepresentable_at_rest() {
    support::tracing_init();
    let state = test_state_with_google(String::new()).await;

    let refused = sqlx::query(
        "INSERT INTO app_grants (subject, client_id, status, created_at) \
         VALUES ('s', 'c', 'ALLOW', '2026-01-01T00:00:00Z')",
    )
    .execute(&state.pool)
    .await;
    assert!(refused.is_err(), "CHECK must reject a foreign status");

    // The documented pair still writes.
    sqlx::query(
        "INSERT INTO app_grants (subject, client_id, status, created_at) \
         VALUES ('s', 'c', 'allow', '2026-01-01T00:00:00Z')",
    )
    .execute(&state.pool)
    .await
    .unwrap();
}

const RP_VERIFIER: &str = "registry-verifier-registry-verifier-registry-verifier-01";

fn sha256(data: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = <Sha256 as sha2::Digest>::new();
    hasher.update(data.as_bytes());
    hasher.finalize().into()
}
