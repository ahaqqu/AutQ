//! Configuration: env file + environment variables + `*_FILE` secret indirection.
//!
//! §4.9 item 16: secrets never live in the process environment. Secret values are
//! read from files (`AUTQ_*_FILE`); on the VPS these are 0600 root-owned files
//! delivered via systemd `LoadCredential=` (`$CREDENTIALS_DIRECTORY`).

use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use crate::error::{AppError, AppResult};

const DEFAULT_LISTEN: &str = "127.0.0.1:8080";
const DEFAULT_PUBLIC_URL: &str = "http://127.0.0.1:8080";
const DEFAULT_DB_URL: &str = "sqlite://data/autq.db?mode=rwc";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Environment {
    Dev,
    Staging,
    Production,
}

impl Environment {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "dev" | "development" => Some(Environment::Dev),
            "staging" => Some(Environment::Staging),
            "production" | "prod" => Some(Environment::Production),
            _ => None,
        }
    }
}

impl fmt::Display for Environment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Environment::Dev => "dev",
            Environment::Staging => "staging",
            Environment::Production => "production",
        })
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub listen: SocketAddr,
    /// Public origin (scheme + host, no trailing slash). Becomes the OIDC
    /// `iss` value once the core lands (§4.4).
    pub public_url: String,
    /// sqlx SQLite URL (`sqlite://...`); supports `?mode=rwc` and `:memory:`.
    pub db_url: String,
    pub environment: Environment,
    /// HMAC key used to derive `audit_log.subject_tag` (§4.9 item 5): logs
    /// correlate subjects without storing raw identifiers.
    pub audit_hmac_key: [u8; 32],
}

impl Config {
    pub fn from_env() -> AppResult<Config> {
        let listen: SocketAddr = env_parsed("AUTQ_LISTEN", DEFAULT_LISTEN)?;
        let public_url = env_str("AUTQ_PUBLIC_URL", DEFAULT_PUBLIC_URL);
        let public_url = public_url.trim_end_matches('/').to_owned();
        let db_url = env_str("AUTQ_DB_URL", DEFAULT_DB_URL);
        let env_name = env_str("AUTQ_ENV", "dev");
        let environment = Environment::parse(&env_name).ok_or_else(|| {
            AppError::Config(format!(
                "AUTQ_ENV must be dev|staging|production, got {env_name:?}"
            ))
        })?;

        let audit_hmac_key = match env_path("AUTQ_AUDIT_HMAC_KEY_FILE") {
            Some(path) => read_key_file(&path)?,
            None if environment == Environment::Dev => {
                tracing::warn!(
                    "AUTQ_AUDIT_HMAC_KEY_FILE unset in dev: using an ephemeral key; \
                     audit subject tags will not be stable across restarts"
                );
                random_key()?
            }
            None => {
                return Err(AppError::Config(
                    "AUTQ_AUDIT_HMAC_KEY_FILE is required in staging/production".to_owned(),
                ))
            }
        };

        Ok(Config {
            listen,
            public_url,
            db_url,
            environment,
            audit_hmac_key,
        })
    }
}

fn env_str(name: &str, default: &str) -> String {
    match std::env::var(name) {
        Ok(value) if !value.trim().is_empty() => value,
        _ => default.to_owned(),
    }
}

fn env_parsed<T: std::str::FromStr>(name: &str, default: &str) -> AppResult<T> {
    let raw = env_str(name, default);
    raw.parse().map_err(|_| {
        AppError::Config(format!(
            "{name}={raw:?} is not a valid {}",
            std::any::type_name::<T>()
        ))
    })
}

fn env_path(name: &str) -> Option<PathBuf> {
    match std::env::var(name) {
        Ok(value) if !value.trim().is_empty() => Some(PathBuf::from(value)),
        _ => None,
    }
}

/// Read a secret file into exactly 32 key bytes (hex or raw).
fn read_key_file(path: &Path) -> AppResult<[u8; 32]> {
    check_secret_permissions(path)?;
    let raw = std::fs::read_to_string(path)
        .map_err(|err| AppError::Config(format!("cannot read {}: {err}", path.display())))?;
    let trimmed = raw.trim();
    let bytes = if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        (0..32)
            .map(|i| {
                u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16).map_err(|err| {
                    AppError::Config(format!("bad hex in {}: {err}", path.display()))
                })
            })
            .collect::<Result<Vec<u8>, AppError>>()?
    } else {
        let bytes = trimmed.as_bytes();
        if bytes.len() < 32 {
            return Err(AppError::Config(format!(
                "{}: key material too short (need ≥ 32 bytes)",
                path.display()
            )));
        }
        bytes[..32].to_vec()
    };
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}

fn check_secret_permissions(path: &Path) -> AppResult<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path)
        .map_err(|err| AppError::Config(format!("cannot stat {}: {err}", path.display())))?;
    let mode = meta.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(AppError::Config(format!(
            "{} is too permissive ({:o}); secret files must be 0600 (§4.9 item 7)",
            path.display(),
            mode & 0o777
        )));
    }
    Ok(())
}

fn random_key() -> AppResult<[u8; 32]> {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key)
        .map_err(|err| AppError::Config(format!("cannot generate key: {err}")))?;
    Ok(key)
}

/// Load `KEY=VALUE` lines from `path` into the process environment without
/// overriding variables that are already set (systemd EnvironmentFile order).
pub fn load_env_file(path: &Path) -> std::io::Result<usize> {
    let raw = std::fs::read_to_string(path)?;
    let mut loaded = 0usize;
    for (lineno, line) in raw.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            tracing::warn!(file = %path.display(), line = lineno + 1, "env file line ignored (no '=')");
            continue;
        };
        let key = key.trim();
        let value = value.trim().trim_matches('"').trim_matches('\'');
        if key.is_empty() || value.is_empty() {
            continue;
        }
        if std::env::var_os(key).is_none() {
            std::env::set_var(key, value);
            loaded += 1;
        }
    }
    tracing::info!(file = %path.display(), loaded, "env file loaded");
    Ok(loaded)
}
