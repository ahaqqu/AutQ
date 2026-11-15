//! Unit tests for the rate-limit layer: bucket keying and keyed-state
//! pruning (audit 2026-11-15 #4 — governor never frees entries on its own).

#![allow(clippy::unwrap_used)]
use super::*;
use std::net::IpAddr;

fn addr(ip: &str) -> Option<SocketAddr> {
    Some(SocketAddr::new(ip.parse::<IpAddr>().unwrap(), 44444))
}

#[test]
fn loopback_peer_trusts_xff_one_hop() {
    // The deployed topology: nginx on loopback, real client in XFF.
    assert_eq!(
        bucket_ip(addr("127.0.0.1"), Some("203.0.113.7")),
        "203.0.113.7"
    );
    assert_eq!(
        bucket_ip(addr("::1"), Some("203.0.113.7, 10.0.0.1")),
        "203.0.113.7"
    );
}

#[test]
fn garbage_or_missing_xff_falls_back_to_peer() {
    assert_eq!(bucket_ip(addr("127.0.0.1"), None), "127.0.0.1");
    assert_eq!(bucket_ip(addr("127.0.0.1"), Some("not-an-ip")), "127.0.0.1");
    assert_eq!(bucket_ip(addr("127.0.0.1"), Some("")), "127.0.0.1");
}

#[test]
fn non_loopback_peer_keys_on_itself_even_with_xff() {
    // A direct attacker cannot widen their limit by sending XFF.
    assert_eq!(
        bucket_ip(addr("203.0.113.9"), Some("1.2.3.4")),
        "203.0.113.9"
    );
}

#[test]
fn no_peer_uses_the_shared_bucket() {
    assert_eq!(bucket_ip(None, Some("1.2.3.4")), "shared");
    assert_eq!(bucket_ip(None, None), "shared");
}

/// A minimal dev-posture Config (empty keyring — the prune path touches no
/// protocol surface).
fn prune_test_config() -> crate::config::Config {
    crate::config::Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        public_url: "https://autq.test".to_owned(),
        db_url: "sqlite://:memory:".to_owned(),
        environment: crate::config::Environment::Dev,
        audit_hmac_key: [0u8; 32],
        google_issuer: "https://accounts.google.com".to_owned(),
        google_client_id: None,
        google_client_secret: None,
        session_ttl_sliding_secs: 7 * 24 * 3600,
        session_ttl_absolute_secs: 30 * 24 * 3600,
        session_cookie_name: "autq_session".to_owned(),
        session_cookie_secure: false,
        keyring: crate::oidc::keys::Keyring::default(),
        admin_token: None,
        m2m_token_ttl_secs: 900,
        rate_limit_authorize_per_sec: 1,
        rate_limit_token_per_sec: 1,
        rate_limit_login_per_sec: 1,
        rate_limit_callback_per_sec: 1,
        rate_limit_jwks_per_sec: 1,
    }
}

/// The audit's bounded reproduction (agents/v3-limiter-prune): with the
/// exact production limiter shape, 1000 distinct keys are retained after
/// their quota window expires — `prune_all()` is the only thing that frees
/// them.
#[test]
fn prune_all_drops_keys_the_window_expired() {
    let config = prune_test_config();
    let limiters = Limiters::new(&config);
    let limiter = limiters
        .inner
        .get(&Scope::Authorize)
        .expect("scope limiter");

    for i in 0..1000 {
        let key = format!("authorize:2001:db8:{i:x}::1");
        // Fresh keys always pass their fresh quota: growth is never
        // throttled by the limiter itself.
        assert!(limiter.check_key(&key).is_ok(), "fresh key {i} must pass");
    }
    assert_eq!(limiter.len(), 1000, "one entry per distinct key");

    // Sleep past the prunability point (now ≥ TAT + gcra.t() ≈ 2 s for
    // per_second(1)). No automatic pruning happens in that window.
    std::thread::sleep(std::time::Duration::from_millis(2600));
    assert_eq!(
        limiter.len(),
        1000,
        "governor retains expired keys until manual housekeeping"
    );

    limiters.prune_all();
    assert_eq!(limiter.len(), 0, "prune_all frees expired keys");
}
