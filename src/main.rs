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
    /// Generate an RSA signing key as PKCS#8 PEM (rotation runbook step 1).
    /// The file is written 0600; the `kid` printed is its RFC 7638 thumbprint.
    Keygen {
        /// Output path for the PEM file (0600).
        #[arg(long, value_name = "PATH")]
        out: PathBuf,
        /// RSA modulus size in bits (≥ 1024).
        #[arg(long, value_name = "BITS", default_value_t = 2048)]
        bits: usize,
    },
}

fn main() {
    let cli = Cli::parse();

    // Note: the eprintln!/println! paths below (env-file errors, keygen
    // output, fatal errors) are deliberate CLI output — they run before or
    // outside any tracing subscriber and are not logging-rule violations.

    if let Some(path) = &cli.env_file {
        if let Err(err) = autq::envfile::load_env_file(path) {
            eprintln!("autq: cannot read env file {}: {err}", path.display());
            std::process::exit(2);
        }
    }

    match &cli.command {
        Cmd::Keygen { out, bits } => {
            if let Err(err) = keygen(out, *bits) {
                eprintln!("autq: keygen failed: {err}");
                std::process::exit(1);
            }
            return;
        }
        Cmd::Serve => {}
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

/// `autq keygen` — write a new signing key, 0600, and report its `kid`.
fn keygen(out: &PathBuf, bits: usize) -> Result<(), AppError> {
    if bits < 1024 {
        return Err(AppError::Config("bits must be ≥ 1024".to_owned()));
    }
    let pem = autq::oidc::keys::generate_pkcs8_pem(bits)?;
    use std::io::Write;
    // Create 0600 from the start (§4.9 item 7): chmod-after-write leaves a
    // window in which the key file is readable under a permissive umask.
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(out).map_err(|err| {
        AppError::Config(format!(
            "cannot create {}: {err} (refusing to overwrite an existing key file)",
            out.display()
        ))
    })?;
    file.write_all(pem.as_bytes())?;
    let kid = autq::oidc::keys::SigningKey::from_pkcs8_pem(&pem)?
        .kid()
        .to_owned();
    println!("wrote {} (0600)\nkid: {kid}", out.display());
    Ok(())
}

async fn serve(cfg: config::Config) -> Result<(), AppError> {
    let pool = state::connect_pool(&cfg.db_url).await?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    tracing::info!(migrations_applied = true, db = %cfg.db_url, "database ready");

    // tower-sessions' SQLite store table (the store's own migration).
    let session_store = tower_sessions_sqlx_store::SqliteStore::new(pool.clone());
    session_store.migrate().await.map_err(AppError::internal)?;

    // JWKS versioning sync (A5/§4.4): register newly-seen kids, retire files
    // that disappeared, and order the keyring by first publication so the
    // newest key signs. Key events are audited.
    let events = autq::store::oidc_keys::sync(&pool, cfg.keyring.keys()).await?;
    let order = autq::store::oidc_keys::order_oldest_first(&pool).await?;
    let mut cfg = cfg;
    cfg.keyring.order_by(&order);
    let app_state = state::AppState::new(pool.clone(), cfg.clone());
    let router = routes::build_router(app_state.clone());
    routes::spawn_session_expiry_task(session_store);
    routes::spawn_db_sweeper(app_state.clone());

    for event in events {
        let (action, kid) = match event.kind {
            autq::store::oidc_keys::KeyEventKind::Added => ("key.added", event.kid),
            autq::store::oidc_keys::KeyEventKind::ReAdded => ("key.readded", event.kid),
            autq::store::oidc_keys::KeyEventKind::Retired => ("key.retired", event.kid),
        };
        audit::record(
            &app_state,
            audit::AuditEvent {
                actor: audit::ACTOR_SYSTEM,
                action,
                client_id: None,
                subject: None,
                ip: None,
                result: audit::RESULT_OK,
                detail: Some(serde_json::json!({ "kid": kid })),
            },
        )
        .await;
    }
    tracing::info!(
        kids = ?app_state.config.keyring.keys().iter().map(|key| key.kid().to_owned()).collect::<Vec<_>>(),
        "signing keys ready"
    );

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
