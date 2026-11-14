//! Env-file loading with systemd EnvironmentFile semantics: real environment
//! variables always win, so `autq --env-file` can only fill defaults.

use std::path::Path;

/// Load `KEY=VALUE` lines from `path` into the process environment without
/// overriding variables that are already set (systemd EnvironmentFile order).
/// Minimal dotenv-style loader: whole-line `#` comments only — inline
/// trailing comments are NOT stripped and would become part of the value
/// (deploy/env examples teach this).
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
