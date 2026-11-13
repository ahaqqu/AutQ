//! Time helpers shared by the audit trail, the stores, and the session
//! lifecycle (§4.8/§4.5): one definition each. These were duplicated up to
//! five times with drifting types (one `now_ms` returned i64, another u64) —
//! the drift is exactly the bug this module exists to prevent.

/// RFC 3339 UTC timestamp for TEXT columns (audit rows, tombstones,
/// `created_at` markers).
pub fn now_iso8601() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

/// Epoch milliseconds — the session lifecycle anchor (§4.5: `created_at`,
/// `last_seen`). Callers that must store it as i64 cast at that boundary.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    #[test]
    fn now_iso8601_is_rfc3339_utc() {
        let now = super::now_iso8601();
        assert!(now.ends_with('Z'), "{now}");
        assert!(now.contains('T'), "{now}");
        let parsed =
            time::OffsetDateTime::parse(&now, &time::format_description::well_known::Rfc3339)
                .unwrap();
        assert_eq!(
            parsed.unix_timestamp() as u64 / 60,
            super::now_ms() / 60_000,
            "within a minute of now"
        );
    }
}
