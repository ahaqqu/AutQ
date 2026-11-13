//! Shared application state and database pool construction.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use openidconnect::core::CoreProviderMetadata;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::SqlitePool;
use tokio::sync::OnceCell;

use crate::config::Config;

#[derive(Clone)]
pub struct AppState {
    pub pool: SqlitePool,
    pub config: Arc<Config>,
    /// HTTP client for the Google upstream leg: redirects disabled (never
    /// follow upstream redirects), tight timeouts (§4.2).
    pub http: reqwest::Client,
    /// Google discovery document, fetched lazily once per process.
    pub google_metadata: OnceCell<CoreProviderMetadata>,
    /// Per-IP rate limiters (§4.9 item 3), built once at construction —
    /// always present; there is no degraded mode that skips rate limiting.
    pub limiters: crate::ratelimit::Limiters,
}

impl fmt::Debug for AppState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Manual impl: limiters/key material are not renderable; never
        // debug-print anything secret-shaped.
        f.debug_struct("AppState")
            .field("config", &self.config)
            .field("http", &self.http)
            .finish_non_exhaustive()
    }
}

impl AppState {
    /// Build state; fails only if the process-level HTTP client cannot be
    /// constructed (a startup-grade failure).
    #[allow(clippy::expect_used)] // reqwest client build failure is unrecoverable at boot
    pub fn new(pool: SqlitePool, config: Config) -> Arc<Self> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(20))
            .build()
            .expect("reqwest client construction");
        Arc::new(Self {
            pool,
            limiters: crate::ratelimit::Limiters::new(&config),
            config: Arc::new(config),
            http,
            google_metadata: OnceCell::new(),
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
