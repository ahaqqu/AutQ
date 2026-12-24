//! A1 acceptance: the scaffold serves `/healthz` against a real SQLite DB.

#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]

mod support;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

#[tokio::test]
async fn healthz_reports_ok_when_database_responds() {
    let state = support::test_state().await;
    let app = support::test_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = support::body_string(response.into_body()).await;
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["status"], "ok");
    assert_eq!(json["db"], true);
    // Build identity surface (audit 2026-11-15 #6): the promotion gate's
    // prober compares this against the promoted artifact. Test builds are
    // never stamped, so the fail-closed default must be served.
    assert_eq!(json["build"], "unknown");
}

#[tokio::test]
async fn unknown_routes_fail_closed_as_404() {
    let state = support::test_state().await;
    let app = support::test_router(state);

    let response = app
        .oneshot(Request::builder().uri("/nope").body(Body::empty()).unwrap())
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let body = support::body_string(response.into_body()).await;
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["error"], "not_found");
}

#[tokio::test]
async fn audit_rows_are_appended_and_subject_tagged() {
    let state = support::test_state().await;

    autq::audit::record(
        &state,
        autq::audit::AuditEvent {
            actor: autq::audit::ACTOR_SYSTEM,
            action: "test.event",
            client_id: Some("bayiq"),
            subject: Some("01AAAAAAAAAAAAAAAAAAAAAAAAAA"),
            ip: Some("127.0.0.1"),
            result: autq::audit::RESULT_OK,
            detail: Some(serde_json::json!({ "k": "v" })),
        },
    )
    .await;

    let rows = autq::audit::recent(&state, 10).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].action, "test.event");
    assert_eq!(rows[0].result, "ok");
    // Raw subject must never land in the audit log.
    assert!(rows[0].subject_tag.is_some());
    assert_ne!(
        rows[0].subject_tag.as_deref(),
        Some("01AAAAAAAAAAAAAAAAAAAAAAAAAA")
    );
    assert_eq!(rows[0].subject_tag.as_ref().map(String::len), Some(16));
    assert_eq!(rows[0].detail.as_deref(), Some(r#"{"k":"v"}"#));
}

#[test]
fn subject_tag_is_stable_and_key_dependent() {
    let key = [7u8; 32];
    let a = autq::audit::subject_tag(&key, "subject-1");
    let b = autq::audit::subject_tag(&key, "subject-1");
    let c = autq::audit::subject_tag(&key, "subject-2");
    let d = autq::audit::subject_tag(&[8u8; 32], "subject-1");
    assert_eq!(a, b);
    assert_ne!(a, c);
    assert_ne!(a, d);
    assert_eq!(a.len(), 16);
}

#[test]
fn subject_tag_matches_hmac_sha256_known_answer() {
    // First 16 hex chars of HMAC-SHA256(key = [0x07; 32], message = "subject-1"),
    // computed independently with Python's hmac/hashlib.
    assert_eq!(
        autq::audit::subject_tag(&[7u8; 32], "subject-1"),
        "bda8e9eae6fd65d1"
    );
}
