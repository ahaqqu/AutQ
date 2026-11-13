//! Error type: fail-closed mapping from internal failures to HTTP responses.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("{0}")]
    BadRequest(String),
    #[error("not found")]
    NotFound,
    #[error("unauthorized")]
    Unauthorized,
    /// Startup/configuration failures (never surface as HTTP).
    #[error("{0}")]
    Config(String),
    #[error("{0}")]
    Internal(String),
}

impl AppError {
    pub fn internal(source: impl std::fmt::Display) -> Self {
        AppError::Internal(source.to_string())
    }
}

pub type AppResult<T> = Result<T, AppError>;

impl From<sqlx::Error> for AppError {
    fn from(err: sqlx::Error) -> Self {
        AppError::internal(err)
    }
}

impl From<sqlx::migrate::MigrateError> for AppError {
    fn from(err: sqlx::migrate::MigrateError) -> Self {
        AppError::internal(err)
    }
}

impl From<std::io::Error> for AppError {
    fn from(err: std::io::Error) -> Self {
        AppError::internal(err)
    }
}

impl From<time::error::Format> for AppError {
    fn from(err: time::error::Format) -> Self {
        AppError::internal(err)
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, code, message) = match &self {
            AppError::BadRequest(message) => {
                (StatusCode::BAD_REQUEST, "bad_request", message.clone())
            }
            AppError::NotFound => (StatusCode::NOT_FOUND, "not_found", "not found".to_owned()),
            AppError::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "unauthorized".to_owned(),
            ),
            AppError::Config(message) => {
                // Configuration errors must never serve a request: fail closed.
                tracing::error!(error = %message, "configuration error");
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "service_unavailable",
                    "misconfigured".to_owned(),
                )
            }
            AppError::Internal(message) => {
                // Log details server-side; never leak internals to clients.
                tracing::error!(error = %message, "internal error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "internal error".to_owned(),
                )
            }
        };
        tracing::info!(status = status.as_u16(), code, "request failed");
        (status, Json(json!({ "error": code, "message": message }))).into_response()
    }
}
