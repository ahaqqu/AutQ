//! Secret-file IO (§4.9 item 16 / §4.9 item 7): the single place that reads
//! key material and enforces the 0600 policy. Secrets never enter the
//! process environment — values come from `AUTQ_*_FILE` files (0600,
//! operator-managed) or systemd `LoadCredential=` files (exempt from the
//! mode rule; isolation comes from the per-unit mount namespace).

use std::path::{Path, PathBuf};

use crate::error::{AppError, AppResult};

/// Read a secret file's trimmed contents (client secrets, keys).
pub(crate) fn read_secret_file(path: &Path) -> AppResult<String> {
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
pub(crate) fn read_key_file(path: &Path) -> AppResult<[u8; 32]> {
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

pub(crate) fn random_key() -> AppResult<[u8; 32]> {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key)
        .map_err(|err| AppError::Config(format!("cannot generate key: {err}")))?;
    Ok(key)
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
