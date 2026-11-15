//! Deployment-posture selectors (audit 2026-11-15 NV-1): fail-closed
//! parsing of the two knobs that decide the whole security posture —
//! `AUTQ_ENV` and the session-cookie `Secure` attribute. A silent dev
//! default on a production host, or a `TRUE`/`1`/`yes` typo that silently
//! strips `Secure` (and with `__Host-`, rejects the cookie at the browser:
//! a silent sign-in outage), are both boot-fatal here.
//!
//! Extracted as pure functions over `Option<&str>` so the acceptance tests
//! can pin the failure behavior without racing the process environment.

use crate::error::{AppError, AppResult};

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

impl std::fmt::Display for Environment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Environment::Dev => "dev",
            Environment::Staging => "staging",
            Environment::Production => "production",
        })
    }
}

/// `AUTQ_ENV` is **required** (rule 1: fail closed) — no silent dev default.
pub(crate) fn parse_environment(raw: Option<&str>) -> AppResult<Environment> {
    let Some(env_name) = raw else {
        return Err(AppError::Config(
            "AUTQ_ENV must be set explicitly (dev|staging|production); \
             refusing to guess the security posture"
                .to_owned(),
        ));
    };
    Environment::parse(env_name).ok_or_else(|| {
        AppError::Config(format!(
            "AUTQ_ENV must be dev|staging|production, got {env_name:?}"
        ))
    })
}

/// The session-cookie `Secure` attribute: unset keeps the environment
/// default; exactly `"true"`/`"false"` are accepted; anything else is a
/// fatal boot error. `"false"` in staging/production additionally requires
/// the explicit `AUTQ_ALLOW_INSECURE_SESSION_COOKIE=true` acknowledgment
/// (a plain-HTTP deployment), or boot fails.
pub(crate) fn resolve_session_cookie_secure(
    environment: Environment,
    secure_override: Option<&str>,
    insecure_escape: Option<&str>,
) -> AppResult<bool> {
    let default_secure = environment != Environment::Dev;
    match secure_override {
        None => Ok(default_secure),
        Some("true") => Ok(true),
        Some("false") => {
            if default_secure && insecure_escape != Some("true") {
                return Err(AppError::Config(
                    "AUTQ_SESSION_COOKIE_SECURE=false is refused in staging/production \
                     without AUTQ_ALLOW_INSECURE_SESSION_COOKIE=true (an explicit \
                     plain-HTTP acknowledgment)"
                        .to_owned(),
                ));
            }
            if default_secure {
                tracing::warn!(
                    environment = %environment,
                    "Secure session cookie disabled by explicit escape flag: \
                     plain-HTTP deployment"
                );
            }
            Ok(false)
        }
        Some(other) => Err(AppError::Config(format!(
            "AUTQ_SESSION_COOKIE_SECURE={other:?} is not valid: only the exact \
             strings \"true\" or \"false\" are accepted (unset it for the \
             environment default)"
        ))),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn autq_env_is_required_and_strict() {
        // No silent dev default: unset aborts the boot.
        assert!(parse_environment(None).is_err());
        assert!(parse_environment(Some("")).is_err());
        // Case-sensitive, like Environment::parse — typos are fatal, not
        // silent postures.
        assert!(parse_environment(Some("DEVELOPMENT")).is_err());
        assert!(parse_environment(Some("developement")).is_err());
        assert_eq!(parse_environment(Some("dev")).unwrap(), Environment::Dev);
        assert_eq!(
            parse_environment(Some("production")).unwrap(),
            Environment::Production
        );
        assert_eq!(
            parse_environment(Some("staging")).unwrap(),
            Environment::Staging
        );
    }

    #[test]
    fn cookie_secure_defaults_follow_the_environment() {
        assert!(!resolve_session_cookie_secure(Environment::Dev, None, None).unwrap());
        assert!(resolve_session_cookie_secure(Environment::Staging, None, None).unwrap());
        assert!(resolve_session_cookie_secure(Environment::Production, None, None).unwrap());
    }

    /// The NV-1 reproductions: `TRUE`/`1`/`yes`/padded all used to fall
    /// through to `false` silently — now each is a fatal config error.
    #[test]
    fn cookie_secure_typo_values_are_fatal() {
        for typo in ["TRUE", "True", "1", "yes", " true", "true ", " false"] {
            assert!(
                resolve_session_cookie_secure(Environment::Production, Some(typo), None).is_err(),
                "{typo:?} must be rejected, not silently false"
            );
        }
    }

    #[test]
    fn cookie_secure_explicit_true_is_accepted_everywhere() {
        for env in [
            Environment::Dev,
            Environment::Staging,
            Environment::Production,
        ] {
            assert!(resolve_session_cookie_secure(env, Some("true"), None).unwrap());
        }
    }

    #[test]
    fn cookie_secure_false_is_dev_ok_and_prod_refused_without_escape() {
        // dev: plain HTTP is the posture; explicit false is fine.
        assert!(!resolve_session_cookie_secure(Environment::Dev, Some("false"), None).unwrap());
        // staging/production: refused without the explicit escape flag.
        assert!(resolve_session_cookie_secure(Environment::Staging, Some("false"), None).is_err());
        assert!(
            resolve_session_cookie_secure(Environment::Production, Some("false"), Some("1"))
                .is_err(),
            "the escape flag itself parses strictly"
        );
        assert!(
            resolve_session_cookie_secure(Environment::Production, Some("false"), Some("true"))
                .is_ok(),
            "explicit acknowledgment enables a plain-HTTP deployment"
        );
    }
}
