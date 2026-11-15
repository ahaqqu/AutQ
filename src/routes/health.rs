//! `GET /healthz` — a real liveness probe: it must touch the database
//! (§5, monitoring requirements), not merely answer from the process. The
//! response also carries the build identity (§8 gate binding, audit
//! 2026-11-15 #6): the promotion gate's prober compares it against the
//! artifact being promoted, so a green gate can only certify the binary
//! that staging actually runs.

use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

use crate::state::AppState;

/// The commit this binary was built from, stamped by the CI/release build
/// (`AUTQ_BUILD_COMMIT=$(git rev-parse HEAD)`); "unknown" when unset
/// (local/dev builds) — which the prober's `--expected-build` treats as a
/// gate failure, never a pass.
pub const BUILD_COMMIT: &str = match option_env!("AUTQ_BUILD_COMMIT") {
    Some(commit) => commit,
    None => "unknown",
};

pub async fn healthz(State(state): State<Arc<AppState>>) -> Response {
    let db_ok: Result<Option<i64>, _> = sqlx::query_scalar("SELECT 1")
        .fetch_optional(&state.pool)
        .await;
    match db_ok {
        Ok(Some(1)) => (
            StatusCode::OK,
            Json(json!({
                "status": "ok",
                "db": true,
                "build": BUILD_COMMIT,
            })),
        )
            .into_response(),
        _ => {
            tracing::error!(db_ok = db_ok.is_ok(), "healthz database probe failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({
                    "status": "degraded",
                    "db": false,
                    "build": BUILD_COMMIT,
                })),
            )
                .into_response()
        }
    }
}
