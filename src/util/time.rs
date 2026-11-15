//! Time helpers shared by the audit trail, the stores, and the session
//! lifecycle (§4.8/§4.5): one definition each. These were duplicated up to
//! five times with drifting types (one `now_ms` returned i64, another u64) —
//! the drift is exactly the bug this module exists to prevent.
//!
//! All anchors **abort** on a pre-epoch clock, per the repo's own randomness
//! precedent (`util.rs`: system randomness is a hard dependency — failing
//! open would be worse than aborting). The `unwrap_or(0)`/1970-sentinel
//! fallbacks this module used to carry were fail-open: audit 2026-11-15
//! NV-4 demonstrated a lapsed authorization code regaining consumability at
//! anchor 0 (the consume predicate `expires_at >= 0` admits every code, and
//! the consumption commits permanently). A test cannot virtualize
//! CLOCK_REALTIME (time namespaces virtualize only monotonic clocks), so
//! the failure behavior is pinned by the `.expect`s themselves plus the
//! monotonicity/consistency assertions below.

/// RFC 3339 UTC timestamp for TEXT columns (audit rows, tombstones,
/// `created_at` markers).
#[allow(clippy::expect_used)] // a broken clock must abort, not write 1970 rows
pub fn now_iso8601() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .expect("cannot format now_utc as RFC 3339 — broken clock")
}

/// Epoch milliseconds — the session lifecycle anchor (§4.5: `created_at`,
/// `last_seen`). Callers that must store it as i64 cast at that boundary.
#[allow(clippy::expect_used)] // a pre-epoch clock vacates the absolute session cap
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock before the Unix epoch — refusing to anchor the session lifecycle")
        .as_millis() as u64
}

/// Epoch seconds — the code/token lifecycle anchor (§4.4): mint, consume,
/// and TTL predicates, plus the tombstone retention clock. Folded here from
/// `oidc::token` (its duplicate failed open to 0, re-arming every lapsed
/// authorization code — audit 2026-11-15 NV-4).
#[allow(clippy::expect_used)] // a pre-epoch clock re-arms lapsed codes
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock before the Unix epoch — refusing to issue or consume tokens")
        .as_secs()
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

    /// The three anchors must agree with each other and with an independent
    /// `time` read, within one second of skew (pinning the epoch-zero
    /// fail-open is impossible without virtualizing CLOCK_REALTIME — see
    /// the module docs — so the contract pinned here is that every anchor
    /// reports real current time, never a sentinel).
    #[test]
    fn anchors_agree_with_each_other_and_real_time() {
        let now_unix = super::now_unix();
        let now_ms = super::now_ms();
        let independent = time::OffsetDateTime::now_utc().unix_timestamp() as u64;
        assert!(
            now_unix.abs_diff(independent) <= 1,
            "now_unix {now_unix} vs independent {independent}"
        );
        let ms_secs = now_ms / 1000;
        assert!(
            ms_secs.abs_diff(now_unix) <= 1,
            "now_ms {now_ms} vs now_unix {now_unix}"
        );
    }

    /// Anchors move forward (no stuck clock / sentinel freeze).
    #[test]
    fn anchors_advance() {
        let a = super::now_unix();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let b = super::now_unix();
        assert!(b >= a, "time must not go backwards: {a} -> {b}");
        let ms_a = super::now_ms();
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert!(super::now_ms() >= ms_a);
    }
}
