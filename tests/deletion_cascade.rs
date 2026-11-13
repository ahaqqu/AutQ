//! A10 acceptance: account deletion cascade — transactional purge, live-code
//! invalidation, tombstones (new sub on return, old sub never reissued),
//! two-key confirmation on the sealed purge op, retention sweep, and the
//! grant-kill-switch interaction (§4.9 item 8, D12, §9.11).

#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]

mod support;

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
const RP_VERIFIER: &str = "deletion-verifier-deletion-verifier-deletion-ver-1";

async fn purge_request(
    app: &axum::Router,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/admin/subjects/purge")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let json: serde_json::Value =
        serde_json::from_str(&body_string(response.into_body()).await).unwrap_or_default();
    (status, json)
}

#[tokio::test]
async fn purge_deletes_everything_and_tombstones() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_full(&mock.base_url, Some(ADMIN_TOKEN)).await;
    let app = support::test_router(state.clone());
    register_client(&state, RP_CLIENT, RP_REDIRECT).await;

    // Login, authorize (a live code exists), then purge.
    let jar = login_via_google(&app, &mock, "/").await;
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
    assert_eq!(
        authorize.status(),
        StatusCode::SEE_OTHER,
        "code issued pre-purge"
    );

    let (sub,): (String,) = sqlx::query_as("SELECT sub FROM users")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    // The login session's id, captured pre-purge (the owner row is the
    // queryable link; the blob lives in tower-sessions' own table).
    let (login_session_id,): (String,) = sqlx::query_as("SELECT session_id FROM session_owners")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    let subject = mock.subject.clone();

    let (status, json) = purge_request(
        &app,
        serde_json::json!({ "google_subject": subject, "confirm_sub": sub }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["purged"], true);
    assert_eq!(json["tombstoned_until_days"], 90);

    // Everything keyed to the identity is gone.
    let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(users, 0);
    let sessions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM session_owners")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(sessions, 0);
    // The tower-sessions blob is gone too — not just its owner row:
    // otherwise the cookie stays authenticated until the sliding TTL dies
    // (7d). Table created by SqliteStore::migrate() (default name); the
    // purge request's own fresh session also lives here, hence the
    // targeted lookup rather than a COUNT(*).
    let blob: Option<(String,)> = sqlx::query_as("SELECT id FROM tower_sessions WHERE id = ?")
        .bind(&login_session_id)
        .fetch_optional(&state.pool)
        .await
        .unwrap();
    assert!(
        blob.is_none(),
        "login session blob purged in the same transaction"
    );
    let codes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM auth_codes")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(codes, 0, "live codes invalidated (§4.9 item 8)");
    let grants: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM app_grants")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(grants, 0);

    // Tombstone live, records the RETIRED sub, no raw identifiers.
    let retired = autq::store::deletions::tombstone_of(&state.pool, &subject)
        .await
        .unwrap()
        .expect("tombstone live");
    assert_eq!(retired, sub);
    let (hash,): (String,) = sqlx::query_as("SELECT google_subject_hash FROM deleted_subjects")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(
        hash,
        sha256_hex(&subject),
        "hash at rest, not the raw subject"
    );
    assert_ne!(hash, subject);

    // The old session cookie no longer authenticates: the blob is gone, so
    // the request carries no session at all.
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
    assert_eq!(
        home.status(),
        StatusCode::SEE_OTHER,
        "purged session bounces to /login"
    );

    // Audit: purge recorded with the subject tag, not the raw identity.
    let rows = autq::audit::recent(&state, 50).await.unwrap();
    let purge_row = rows
        .iter()
        .find(|r| r.action == "admin.purge")
        .expect("purge audited");
    assert_eq!(purge_row.subject_tag.as_ref().map(String::len), Some(16));

    mock.shutdown().await;
}

#[tokio::test]
async fn returning_account_gets_a_new_sub_never_the_old_one() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_full(&mock.base_url, Some(ADMIN_TOKEN)).await;
    let app = support::test_router(state.clone());
    register_client(&state, RP_CLIENT, RP_REDIRECT).await;

    let _jar = login_via_google(&app, &mock, "/").await;
    let (original_sub,): (String,) = sqlx::query_as("SELECT sub FROM users")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    let subject = mock.subject.clone();

    let (status, _) = purge_request(
        &app,
        serde_json::json!({ "google_subject": subject, "confirm_sub": original_sub }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // The same Google account returns (fresh browser session).
    let _jar2 = login_via_google(&app, &mock, "/").await;
    let (returned_sub,): (String,) = sqlx::query_as("SELECT sub FROM users")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_ne!(
        returned_sub, original_sub,
        "§9.11(a): a returning account is issued a NEW sub — the old one must never resurrect"
    );

    mock.shutdown().await;
}

#[tokio::test]
async fn purge_requires_two_key_confirmation() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_full(&mock.base_url, Some(ADMIN_TOKEN)).await;
    let app = support::test_router(state.clone());
    register_client(&state, RP_CLIENT, RP_REDIRECT).await;
    let _jar = login_via_google(&app, &mock, "/").await;
    let (sub,): (String,) = sqlx::query_as("SELECT sub FROM users")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    let subject = mock.subject.clone();

    // Wrong confirm_sub → refused, nothing purged.
    let (status, json) = purge_request(
        &app,
        serde_json::json!({ "google_subject": subject, "confirm_sub": "01WRONGWRONGWRONGWRONGWRONGWR" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        json["error"],
        "confirm_sub does not match the canonical sub"
    );
    let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(users, 1, "no purge on confirmation mismatch");

    // Without the admin token → sealed surface refuses.
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/admin/subjects/purge")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "google_subject": subject, "confirm_sub": sub })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // Unknown subject → 404.
    let (status, _) = purge_request(
        &app,
        serde_json::json!({ "google_subject": "ghost-9999", "confirm_sub": sub }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    mock.shutdown().await;
}

#[tokio::test]
async fn tombstone_sweep_drops_expired_rows() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_full(&mock.base_url, Some(ADMIN_TOKEN)).await;
    let app = support::test_router(state.clone());
    register_client(&state, RP_CLIENT, RP_REDIRECT).await;

    let _jar = login_via_google(&app, &mock, "/").await;
    let (sub,): (String,) = sqlx::query_as("SELECT sub FROM users")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    let (status, _) = purge_request(
        &app,
        serde_json::json!({ "google_subject": mock.subject, "confirm_sub": sub }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        autq::store::deletions::sweep_expired_tombstones(&state.pool)
            .await
            .unwrap(),
        0,
        "fresh tombstone survives the sweep"
    );

    // Age the tombstone past retention, sweep removes it.
    sqlx::query("UPDATE deleted_subjects SET expires_at = 0")
        .execute(&state.pool)
        .await
        .unwrap();
    assert_eq!(
        autq::store::deletions::sweep_expired_tombstones(&state.pool)
            .await
            .unwrap(),
        1
    );

    mock.shutdown().await;
}

#[tokio::test]
async fn unauthenticated_authorize_after_purge_reenters_login_not_old_session() {
    support::tracing_init();
    let mock = support::mock_google::MockGoogle::start().await;
    let state = test_state_with_google(mock.base_url.clone()).await;
    let app = support::test_router(state.clone());
    register_client(&state, RP_CLIENT, RP_REDIRECT).await;

    // Direct store-level purge (no admin surface in this instance).
    let jar = login_via_google(&app, &mock, "/").await;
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

    let (sub,): (String,) = sqlx::query_as("SELECT sub FROM users")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    autq::store::deletions::purge_by_google_subject(&state.pool, &mock.subject)
        .await
        .unwrap()
        .expect("purge succeeds");
    let _ = sub;

    // The authorize attempt now re-enters login: the session's identity is
    // gone and the authorize handler treats it as logged out (A3 behavior).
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
        loc.starts_with("/login"),
        "purged identity ⇒ no code issuance, back to login: {loc}"
    );

    mock.shutdown().await;
}

fn sha256(data: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = <Sha256 as sha2::Digest>::new();
    hasher.update(data.as_bytes());
    hasher.finalize().into()
}

fn sha256_hex(data: &str) -> String {
    support::hex(&sha256(data))
}
