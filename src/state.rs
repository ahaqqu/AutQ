//! Shared application state and database pool construction.

use std::sync::Arc;

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::SqlitePool;

use crate::config::Config;

#[derive(Debug, Clone)]
pub struct AppState {
    pub pool: SqlitePool,
    pub config: Arc<Config>,
}

impl AppState {
    pub fn new(pool: SqlitePool, config: Config) -> Arc<Self> {
        Arc::new(Self {
            pool,
            config: Arc::new(config),
        })
    }
}

/// Open the SQLite pool with the postures the design requires:
/// WAL journal (§4.8/§4.2), a busy timeout for the single-writer, and
/// `synchronous=NORMAL` for the WAL write profile.
pub async fn connect_pool(db_url: &str) -> Result<SqlitePool, crate::error::AppError> {
    ensure_parent_dir(db_url);

    let options = db_url
        .parse::<SqliteConnectOptions>()
        .map_err(|err| crate::error::AppError::Config(format!("AUTQ_DB_URL invalid: {err}")))?
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .busy_timeout(std::time::Duration::from_millis(5_000))
        .foreign_keys(true);

    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(options)
        .await
        .map_err(crate::error::AppError::internal)?;

    Ok(pool)
}

/// SQLite refuses to create the database file when its parent directory is
/// missing; create it so a first boot with the default `data/autq.db` works.
fn ensure_parent_dir(db_url: &str) {
    if db_url.contains("mode=memory") || db_url.contains(":memory:") {
        return;
    }
    let raw = db_url.split('?').next().unwrap_or(db_url);
    let path = raw
        .trim_start_matches("sqlite://")
        .trim_start_matches("sqlite:");
    if path.is_empty() || path == ":memory:" {
        return;
    }
    if let Some(parent) = std::path::Path::new(path).parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(err) = std::fs::create_dir_all(parent) {
                tracing::warn!(dir = %parent.display(), error = %err, "cannot create db parent dir");
            }
        }
    }
}
