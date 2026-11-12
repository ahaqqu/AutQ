//! In-process test harness.
//!
//! The seam the architecture doc names (§3): the whole axum router driven via
//! `tower::ServiceExt::oneshot`, against a real SQLite database in shared-cache
//! memory — no HTTP server, no mocks below the Google upstream boundary.
//!
//! Keys here are synthetic fixtures (§4.9 item 7); nothing real enters tests.

#![allow(dead_code)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]

use std::sync::Arc;

use axum::Router;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

use autq::config::{Config, Environment};
use autq::state::AppState;

/// Build an app state over an isolated in-memory SQLite database.
pub async fn test_state() -> Arc<AppState> {
    let name = format!("autq_test_{}", hex(&random_bytes(8)));
    let url = format!("sqlite://file/{name}?mode=memory&cache=shared");
    let options: SqliteConnectOptions = url.parse().unwrap();
    let options = options
        // WAL is meaningless for memory DBs; the shared cache makes every
        // pooled connection see the same database.
        .busy_timeout(std::time::Duration::from_millis(5_000))
        .foreign_keys(true);

    let pool = SqlitePoolOptions::new()
        .max_connections(1) // single-writer discipline, matches production shape
        .connect_with(options)
        .await
        .unwrap();

    sqlx::migrate!("./migrations").run(&pool).await.unwrap();

    let config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        public_url: "https://autq.test".to_owned(),
        db_url: url,
        environment: Environment::Dev,
        audit_hmac_key: random_bytes(32).try_into().unwrap(),
    };
    AppState::new(pool, config)
}

pub fn test_router(state: Arc<AppState>) -> Router {
    autq::routes::build_router(state)
}

pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    getrandom::fill(&mut buf).unwrap();
    buf
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub async fn body_string(body: axum::body::Body) -> String {
    let bytes = http_body_util::BodyExt::collect(body)
        .await
        .unwrap()
        .to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}
