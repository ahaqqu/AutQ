//! `GET /healthz` — a real liveness probe: it must touch the database
//! (§5, monitoring requirements), not merely answer from the process.

use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

use crate::state::AppState;

pub async fn healthz(State(state): State<Arc<AppState>>) -> Response {
    let db_ok: Result<Option<i64>, _> = sqlx::query_scalar("SELECT 1")
        .fetch_optional(&state.pool)
        .await;
    match db_ok {
        Ok(Some(1)) => {
            (StatusCode::OK, Json(json!({ "status": "ok", "db": true }))).into_response()
        }
        _ => {
            tracing::error!(db_ok = db_ok.is_ok(), "healthz database probe failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "status": "degraded", "db": false })),
            )
                .into_response()
        }
    }
}
