//! AutQ binary: env-file loading, configuration, JSON logging, serve.

use std::path::PathBuf;

use clap::Parser;

use autq::config;
use autq::error::AppError;
use autq::{audit, logging, routes, state};

#[derive(Debug, Parser)]
#[command(name = "autq", version, about = "AutQ identity provider")]
struct Cli {
    /// Optional env file loaded before configuration (systemd EnvironmentFile
    /// semantics: real environment variables always win).
    #[arg(long, value_name = "PATH", global = true)]
    env_file: Option<PathBuf>,

    #[command(subcommand)]
    command: Cmd,
}

#[derive(Debug, clap::Subcommand)]
enum Cmd {
    /// Run the HTTP server.
    Serve,
}

fn main() {
    let cli = Cli::parse();

    if let Some(path) = &cli.env_file {
        if let Err(err) = config::load_env_file(path) {
            eprintln!("autq: cannot read env file {}: {err}", path.display());
            std::process::exit(2);
        }
    }

    let cfg = match config::Config::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("autq: configuration error: {err}");
            std::process::exit(2);
        }
    };

    logging::init(&cfg.environment.to_string());

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build();
    match runtime {
        Ok(rt) => {
            let code = rt.block_on(serve(cfg)).err().map_or(0, |err| {
                eprintln!("autq: fatal: {err}");
                1
            });
            std::process::exit(code);
        }
        Err(err) => {
            eprintln!("autq: cannot start async runtime: {err}");
            std::process::exit(2);
        }
    }
}

async fn serve(cfg: config::Config) -> Result<(), AppError> {
    let pool = state::connect_pool(&cfg.db_url).await?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    tracing::info!(migrations_applied = true, db = %cfg.db_url, "database ready");

    // tower-sessions' SQLite store table (the store's own migration).
    let session_store = tower_sessions_sqlx_store::SqliteStore::new(pool.clone());
    session_store.migrate().await.map_err(AppError::internal)?;

    let app_state = state::AppState::new(pool.clone(), cfg.clone());
    let router = routes::build_router(app_state.clone());
    routes::spawn_session_expiry_task(session_store);
    routes::spawn_db_sweeper(pool);

    // Startup is itself an audited event: the trail must exist from boot
    // (§4.9 item 5).
    audit::record(
        &app_state,
        audit::AuditEvent {
            actor: audit::ACTOR_SYSTEM,
            action: "service.start",
            client_id: None,
            subject: None,
            ip: None,
            result: audit::RESULT_OK,
            detail: Some(serde_json::json!({ "listen": cfg.listen.to_string() })),
        },
    )
    .await;

    let listener = tokio::net::TcpListener::bind(cfg.listen).await?;
    tracing::info!(listen = %cfg.listen, public_url = %cfg.public_url, "autq listening");

    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;

    audit::record(
        &app_state,
        audit::AuditEvent {
            actor: audit::ACTOR_SYSTEM,
            action: "service.stop",
            client_id: None,
            subject: None,
            ip: None,
            result: audit::RESULT_OK,
            detail: None,
        },
    )
    .await;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c().await.ok();
    };
    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                term.recv().await;
            }
            Err(err) => tracing::warn!(error = %err, "cannot install SIGTERM handler"),
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown signal received");
}
