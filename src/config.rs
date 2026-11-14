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
const DEFAULT_GOOGLE_ISSUER: &str = "https://accounts.google.com";
/// Sliding refresh window for the SSO session cookie (§4.5).
const DEFAULT_SESSION_TTL_SLIDING_SECS: u64 = 7 * 24 * 3600;
/// Absolute lifetime cap — sliding-only refresh would let a session never
/// expire, which is not what "revocable" means (§4.5).
const DEFAULT_SESSION_TTL_ABSOLUTE_SECS: u64 = 30 * 24 * 3600;
/// m2m access-token TTL (§4.4: ≤ 15 min, hard-capped).
const DEFAULT_M2M_TOKEN_TTL_SECS: u64 = 900;
/// Per-IP rate-limit defaults (§4.9 item 3): requests/second per scope.
/// The capacity envelope (§4.12) peaks at ~2 logins/s fleet-wide, so these
/// are generous for humans and painful for scripts.
const DEFAULT_RATE_LIMIT_AUTHORIZE_PER_SEC: u64 = 20;
const DEFAULT_RATE_LIMIT_TOKEN_PER_SEC: u64 = 20;
const DEFAULT_RATE_LIMIT_LOGIN_PER_SEC: u64 = 5;
/// JWKS (§4.9 item 11): generous burst for RPs revalidating after rotation.
const DEFAULT_RATE_LIMIT_JWKS_PER_SEC: u64 = 50;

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
    /// Google upstream issuer (default: real Google; tests point at a mock).
    pub google_issuer: String,
    /// Google OAuth client ID — one client for the whole fleet (§9.9).
    pub google_client_id: Option<String>,
    /// Google OAuth client secret, read from a file (§4.9 item 16).
    pub google_client_secret: Option<String>,
    /// Sliding session lifetime (seconds).
    pub session_ttl_sliding_secs: u64,
    /// Absolute session lifetime cap (seconds).
    pub session_ttl_absolute_secs: u64,
    /// Session cookie name. Production/staging use the `__Host-` prefix so the
    /// browser enforces host-only + Secure + Path=/ (§4.5/D10).
    pub session_cookie_name: String,
    /// `Secure` attribute; required (and only meaningful) with `__Host-` over TLS.
    pub session_cookie_secure: bool,
    /// RS256 signing keys (§4.4): `AUTQ_KEYS_DIR` (rotation with overlap) or
    /// the single-file `AUTQ_SIGNING_KEY_FILE`. An empty keyring (dev without
    /// either) makes the OIDC core fail closed (400/503) on its endpoints.
    pub keyring: crate::oidc::keys::Keyring,
    /// Admin bearer token for the sealed `/internal/admin` surface (§4.6).
    /// Unset ⇒ the admin surface is shut entirely (fail closed).
    pub admin_token: Option<String>,
    /// m2m access-token TTL (§4.4: hard cap 900 s / 15 min).
    pub m2m_token_ttl_secs: u64,
    /// Per-IP rate limits (§4.9 item 3), requests/second per scope.
    pub rate_limit_authorize_per_sec: u64,
    pub rate_limit_token_per_sec: u64,
    pub rate_limit_login_per_sec: u64,
    pub rate_limit_jwks_per_sec: u64,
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

        let google_issuer = env_str("AUTQ_GOOGLE_ISSUER", DEFAULT_GOOGLE_ISSUER);
        let google_client_id = env_opt_str("AUTQ_GOOGLE_CLIENT_ID");
        let google_client_secret = match env_path("AUTQ_GOOGLE_CLIENT_SECRET_FILE") {
            Some(path) => Some(read_secret_file(&path)?),
            None => None,
        };
        if environment != Environment::Dev && google_client_id.is_none() {
            return Err(AppError::Config(
                "AUTQ_GOOGLE_CLIENT_ID is required in staging/production".to_owned(),
            ));
        }
        if google_client_id.is_some() != google_client_secret.is_some() {
            return Err(AppError::Config(
                "AUTQ_GOOGLE_CLIENT_ID and AUTQ_GOOGLE_CLIENT_SECRET_FILE must be set together"
                    .to_owned(),
            ));
        }

        let session_ttl_sliding_secs = env_parsed(
            "AUTQ_SESSION_TTL_SLIDING_SECS",
            &DEFAULT_SESSION_TTL_SLIDING_SECS.to_string(),
        )?;
        let session_ttl_absolute_secs = env_parsed(
            "AUTQ_SESSION_TTL_ABSOLUTE_SECS",
            &DEFAULT_SESSION_TTL_ABSOLUTE_SECS.to_string(),
        )?;
        if session_ttl_absolute_secs < session_ttl_sliding_secs {
            return Err(AppError::Config(
                "AUTQ_SESSION_TTL_ABSOLUTE_SECS must be ≥ AUTQ_SESSION_TTL_SLIDING_SECS".to_owned(),
            ));
        }
        let (default_cookie_name, default_secure) = if environment == Environment::Dev {
            ("autq_session", false)
        } else {
            // `__Host-` prefix: the browser enforces host-only, Secure, Path=/
            // (§4.5 D10). Requires TLS in front (nginx + certbot, §5).
            ("__Host-autq_session", true)
        };
        let session_cookie_name = env_str("AUTQ_SESSION_COOKIE", default_cookie_name);
        let session_cookie_secure = if env_opt_str("AUTQ_SESSION_COOKIE_SECURE").is_some() {
            env_opt_str("AUTQ_SESSION_COOKIE_SECURE").as_deref() == Some("true")
        } else {
            default_secure
        };

        // RS256 signing keys (§4.4/A5): AUTQ_KEYS_DIR (multi-key, rotation
        // with overlap) or the single AUTQ_SIGNING_KEY_FILE; exactly one.
        let keys_dir = env_path("AUTQ_KEYS_DIR");
        let key_file = env_path("AUTQ_SIGNING_KEY_FILE");
        let keyring = match (keys_dir, key_file) {
            (Some(_), Some(_)) => {
                return Err(AppError::Config(
                    "set AUTQ_KEYS_DIR or AUTQ_SIGNING_KEY_FILE, not both".to_owned(),
                ));
            }
            (Some(dir), None) => crate::oidc::keys::Keyring::from_dir(&dir)?,
            (None, Some(path)) => {
                let pem = read_secret_file(&path)?;
                crate::oidc::keys::Keyring::single(&pem)?
            }
            (None, None) => {
                if environment != Environment::Dev {
                    return Err(AppError::Config(
                        "AUTQ_KEYS_DIR or AUTQ_SIGNING_KEY_FILE is required in staging/production"
                            .to_owned(),
                    ));
                }
                tracing::warn!(
                    "no signing keys configured in dev: OIDC endpoints will fail closed"
                );
                crate::oidc::keys::Keyring::default()
            }
        };

        let rate_limit_authorize_per_sec = env_parsed(
            "AUTQ_RATE_LIMIT_AUTHORIZE_PER_SEC",
            &DEFAULT_RATE_LIMIT_AUTHORIZE_PER_SEC.to_string(),
        )?;
        let rate_limit_token_per_sec = env_parsed(
            "AUTQ_RATE_LIMIT_TOKEN_PER_SEC",
            &DEFAULT_RATE_LIMIT_TOKEN_PER_SEC.to_string(),
        )?;
        let rate_limit_login_per_sec = env_parsed(
            "AUTQ_RATE_LIMIT_LOGIN_PER_SEC",
            &DEFAULT_RATE_LIMIT_LOGIN_PER_SEC.to_string(),
        )?;
        let rate_limit_jwks_per_sec = env_parsed(
            "AUTQ_RATE_LIMIT_JWKS_PER_SEC",
            &DEFAULT_RATE_LIMIT_JWKS_PER_SEC.to_string(),
        )?;

        let m2m_token_ttl_secs = env_parsed(
            "AUTQ_M2M_TOKEN_TTL_SECS",
            &DEFAULT_M2M_TOKEN_TTL_SECS.to_string(),
        )?;
        if m2m_token_ttl_secs > crate::oidc::token::M2M_TOKEN_TTL_CAP_SECS {
            return Err(AppError::Config(format!(
                "AUTQ_M2M_TOKEN_TTL_SECS exceeds the hard cap of {} s (§4.4)",
                crate::oidc::token::M2M_TOKEN_TTL_CAP_SECS
            )));
        }

        let admin_token = match env_path("AUTQ_ADMIN_TOKEN_FILE") {
            Some(path) => Some(read_secret_file(&path)?),
            None => None,
        };

        Ok(Config {
            listen,
            public_url,
            db_url,
            environment,
            audit_hmac_key,
            google_issuer,
            google_client_id,
            google_client_secret,
            session_ttl_sliding_secs,
            session_ttl_absolute_secs,
            session_cookie_name,
            session_cookie_secure,
            keyring,
            admin_token,
            m2m_token_ttl_secs,
            rate_limit_authorize_per_sec,
            rate_limit_token_per_sec,
            rate_limit_login_per_sec,
            rate_limit_jwks_per_sec,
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

fn env_opt_str(name: &str) -> Option<String> {
    match std::env::var(name) {
        Ok(value) if !value.trim().is_empty() => Some(value),
        _ => None,
    }
}

/// Read a secret file's trimmed contents (client secrets, keys).
fn read_secret_file(path: &Path) -> AppResult<String> {
    check_secret_permissions(path)?;
    let raw = std::fs::read_to_string(path)
        .map_err(|err| AppError::Config(format!("cannot read {}: {err}", path.display())))?;
    let trimmed = raw.trim().to_owned();
    if trimmed.is_empty() {
        return Err(AppError::Config(format!("{} is empty", path.display())));
    }
    Ok(trimmed)
}

/// Read a secret file into exactly 32 key bytes (hex or raw).
fn read_key_file(path: &Path) -> AppResult<[u8; 32]> {
    let trimmed = read_secret_file(path)?;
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

pub(crate) fn check_secret_permissions(path: &Path) -> AppResult<()> {
    let credentials_dir = std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from);
    check_secret_permissions_in(path, credentials_dir.as_deref())
}

fn check_secret_permissions_in(path: &Path, credentials_dir: Option<&Path>) -> AppResult<()> {
    use std::os::unix::fs::PermissionsExt;
    // systemd LoadCredential= files are exempt from the 0600 rule: their mode
    // is systemd-managed (0440 on Debian 12) and the isolation comes from the
    // per-unit mount namespace — only the unit can see /run/credentials/<unit>
    // at all. The 0600 rule (§4.9 item 7) governs operator-managed secret
    // files on the host filesystem, outside any credentials directory.
    if credentials_dir.is_some_and(|dir| path.starts_with(dir)) {
        return Ok(());
    }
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
/// Minimal dotenv-style loader with systemd EnvironmentFile semantics:
/// whole-line `#` comments only — inline trailing comments are NOT stripped
/// and would become part of the value (deploy/env examples teach this).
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

#[cfg(test)]
mod secret_permission_tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn write_with_mode(path: &Path, mode: u32) {
        std::fs::write(path, "x".repeat(64)).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn operator_managed_secret_files_still_require_0600() {
        let dir = std::env::temp_dir().join("autq-perm-test-operator");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit-hmac.key");
        write_with_mode(&path, 0o640);
        let err = check_secret_permissions_in(&path, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("too permissive"), "got: {err}");
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn systemd_credentials_are_exempt_from_the_0600_rule() {
        let dir = std::env::temp_dir().join("autq-perm-test-credentials");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit-hmac-key");
        write_with_mode(&path, 0o440);
        check_secret_permissions_in(&path, Some(&dir)).unwrap();
        std::fs::remove_file(&path).unwrap();
    }
}
