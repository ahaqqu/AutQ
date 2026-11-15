//! Router assembly: routes + session layer (tower-sessions) + tracing.

pub mod admin;
pub mod admin_guard;
pub mod admin_purge;
pub mod admin_validate;
pub mod authorize;
pub mod discovery;
pub mod google;
pub mod health;
pub mod home;
pub mod jwks;
pub mod login;
pub mod pages;
pub mod token;
pub mod token_authcode;

use std::sync::Arc;

use axum::routing::{get, post};
use axum::Router;
use tower_sessions::cookie::SameSite;
use tower_sessions::{ExpiredDeletion, Expiry, SessionManagerLayer};
use tower_sessions_sqlx_store::SqliteStore;

use crate::state::AppState;

pub fn build_router(state: Arc<AppState>) -> Router {
    let session_layer = SessionManagerLayer::new(SqliteStore::new(state.pool.clone()))
        .with_name(state.config.session_cookie_name.clone())
        .with_secure(state.config.session_cookie_secure)
        .with_http_only(true)
        .with_same_site(SameSite::Lax)
        // Sliding inactivity window (§4.5); the absolute cap is enforced in
        // `home::current_user_id` from the session-stored creation time.
        .with_expiry(Expiry::OnInactivity(time::Duration::seconds(
            state.config.session_ttl_sliding_secs as i64,
        )));

    // Sealed admin surface (A4, §4.6) — never proxied publicly (A7). Built
    // as a sub-router layered with the seal so it runs BEFORE handler
    // extraction: a fallible `Json` rejection must never leak the surface
    // or skip the denial audit (audit 2026-11-15 #5).
    let admin = Router::new()
        .route(
            "/internal/admin/clients",
            post(admin::register_client).get(admin::list_clients),
        )
        .route("/internal/admin/clients/revoke", post(admin::revoke_client))
        .route("/internal/admin/grants", post(admin::set_grant))
        .route(
            "/internal/admin/subjects/purge",
            post(admin_purge::purge_subject),
        )
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            admin_guard::seal,
        ));

    Router::new()
        .route("/healthz", get(health::healthz))
        .route("/", get(home::home))
        .route("/login", get(login::login_page))
        .route("/login/google", get(google::start))
        .route("/login/google/callback", get(google::callback))
        .route("/logout", post(home::logout))
        // OIDC core (A3, §4.3)
        .route("/authorize", get(authorize::authorize))
        .merge(admin)
        .route("/token", post(token::token))
        .route(
            "/.well-known/openid-configuration",
            get(discovery::discovery),
        )
        .route("/.well-known/jwks.json", get(jwks::jwks))
        .fallback(fallback)
        .layer(session_layer)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::ratelimit::rate_limit,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::secure_headers::secure_headers,
        ))
        .layer(tower_http::trace::TraceLayer::new_for_http())
        .with_state(state)
}

async fn fallback() -> crate::error::AppError {
    crate::error::AppError::NotFound
}

/// Run the session-expiry sweeper (§4.5: expired rows must not accumulate).
pub fn spawn_session_expiry_task(store: SqliteStore) {
    tokio::spawn(async move {
        let task = store
            .clone()
            .continuously_delete_expired(tokio::time::Duration::from_secs(60));
        if let Err(err) = task.await {
            tracing::error!(error = %err, "session expiry sweeper stopped");
        }
    });
}

/// Run the hourly hygiene sweeper: expired authorization codes are dead
/// weight (T1: 60-second TTL) and must not accumulate (§4.8); expired
/// tombstones are dropped once their retention window elapses (§9.11, A10);
/// and the rate limiters' keyed state is pruned — governor keeps one
/// permanent entry per key ever seen, so housekeeping is manual
/// (audit 2026-11-15 #4).
pub fn spawn_db_sweeper(state: Arc<AppState>) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(3600));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            match crate::store::codes::delete_expired(&state.pool).await {
                Ok(deleted) => tracing::info!(deleted, "expired auth_code sweep complete"),
                Err(err) => tracing::error!(error = %err, "expired auth_code sweep failed"),
            }
            match crate::store::deletions::sweep_expired_tombstones(&state.pool).await {
                Ok(deleted) => tracing::info!(deleted, "tombstone retention sweep complete"),
                Err(err) => tracing::error!(error = %err, "tombstone retention sweep failed"),
            }
            state.limiters.prune_all();
            tracing::debug!("rate limiter keyed-state prune complete");
        }
    });
}
