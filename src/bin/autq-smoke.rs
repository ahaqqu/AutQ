//! `autq-smoke` — the A8 promotion-gate prober (§4.3 conformance subset,
//! runbook-not-workflow per Appendix B).
//!
//! Run against a LIVE deployment (staging before any production promotion):
//!
//! ```sh
//! autq-smoke --base-url https://autq-staging.ahaqqu.com \
//!     --client-id smoke-probe --redirect-uri http://127.0.0.1:0/callback \
//!     --expected-build <commit>
//! ```
//!
//! Checks, all unauthenticated (no identity is created or touched):
//! 0. build identity: `/healthz` must serve the exact commit of the
//!    artifact under test (`--expected-build`; audit 2026-11-15 #6 — the
//!    gate's verdict must be bound to the promoted binary, not to any
//!    conformant server that happens to answer)
//! 1. discovery: issuer/endpoints/algorithms/S256/iss-parameter flag
//! 2. JWKS: served with kid, ETag + Cache-Control, If-None-Match → 304
//! 3. /authorize: unauthenticated bounce to /login carrying the raw query;
//!    unknown client → 400 (no redirect to unvalidated URI)
//! 4. PKCE `plain` rejection, missing-`nonce`/`state` rejection, and
//!    exact-redirect-match — reachable with an optionally registered probe
//!    client (`--client-id`/`--redirect-uri`; register once via the sealed
//!    admin path per docs/STAGING.md)
//!
//! Fail-closed contract (audit 2026-11-15 #7): every scheduled probe
//! records a Check on BOTH outcomes — a transport error is a failed Check,
//! never a skipped one — and `finish` exits nonzero whenever fewer checks
//! ran than were scheduled. Exit code 0 = all green (the promotion gate).
//! The interactive Google-leg full flow lives in `scripts/smoke/smoke.mjs`
//! (Playwright); both must be green per docs/DEPLOY.md hard gates.

// Ops tool: construction failures (runtime, HTTP client) are fatal by
// design — there is no meaningful degraded mode for a prober.
#![allow(clippy::expect_used)]

use base64::Engine;
use clap::Parser;
use serde_json::Value;
use sha2::Digest;

#[derive(Parser)]
#[command(name = "autq-smoke", about = "AutQ staging smoke + conformance prober")]
struct Args {
    /// Base URL of the deployment under test (no trailing slash).
    #[arg(long)]
    base_url: String,
    /// Registered probe RP client id (enables the authorize-parameter checks).
    #[arg(long)]
    client_id: Option<String>,
    /// Registered probe redirect URI (exact match target).
    #[arg(long)]
    redirect_uri: Option<String>,
    /// Expected build identity (§8 gate binding): the commit the promoted
    /// artifact was built from. When set, `/healthz` must serve exactly
    /// this value — mismatch, `unknown`, or absence fails the gate.
    #[arg(long)]
    expected_build: Option<String>,
}

/// What the prober is scheduled to check (drives the deterministic tally).
struct ProbeTarget {
    client_id: Option<String>,
    redirect_uri: Option<String>,
    expected_build: Option<String>,
}

/// The deterministic check schedule. A conformant deployment yields exactly
/// this many Checks; fewer means a probe was skipped, and a partially-run
/// gate can never exit 0 (audit 2026-11-15 #7).
fn scheduled_total(target: &ProbeTarget) -> usize {
    // 5 discovery + 3 jwks (kid, cache headers, etag 304) + 1 bounce
    // + 1 unknown-client = 10.
    let mut total = 10;
    if target.client_id.is_some() && target.redirect_uri.is_some() {
        total += 4; // exact_redirect_match, pkce_plain, nonce, state
    }
    if target.expected_build.is_some() {
        total += 1;
    }
    total
}

#[derive(Debug)]
struct Check {
    name: &'static str,
    ok: bool,
    detail: String,
}

/// The `/healthz` build-identity verdict: the gate binds its result to the
/// promoted artifact, so `unknown` (unstamped binary), a missing field, or
/// a mismatch are all failures (audit 2026-11-15 #6).
fn evaluate_build(body: &Value, expected: &str) -> (bool, String) {
    match body["build"].as_str() {
        None => (false, "healthz carries no \"build\" field".to_owned()),
        Some("unknown") => (
            false,
            "healthz build=unknown (binary built without AUTQ_BUILD_COMMIT)".to_owned(),
        ),
        Some(served) if served == expected => (true, format!("build={served}")),
        Some(served) => (false, format!("build={served} expected={expected}")),
    }
}

fn main() {
    let args = Args::parse();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("async runtime");
    runtime.block_on(run(args));
}

async fn run(args: Args) {
    let base = args.base_url.trim_end_matches('/').to_owned();
    let target = ProbeTarget {
        client_id: args.client_id,
        redirect_uri: args.redirect_uri,
        expected_build: args.expected_build,
    };
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .expect("http client");

    let checks = run_checks(&client, &base, &target).await;
    finish(&checks, scheduled_total(&target));
}

/// The full probe sequence. Early-returning with a partial vector is
/// itself fail-closed: `finish` counts the tally and exits nonzero when
/// fewer checks ran than were scheduled.
async fn run_checks(client: &reqwest::Client, base: &str, target: &ProbeTarget) -> Vec<Check> {
    let mut checks: Vec<Check> = Vec::new();

    // --- build identity (§8 gate binding, audit 2026-11-15 #6) -------------
    if let Some(expected) = &target.expected_build {
        let (ok, detail) = match client.get(format!("{base}/healthz")).send().await {
            Ok(resp) if resp.status().is_success() => {
                let body = resp.json::<Value>().await.unwrap_or_default();
                evaluate_build(&body, expected)
            }
            Ok(resp) => (false, format!("healthz HTTP {}", resp.status())),
            Err(err) => (false, err.to_string()),
        };
        checks.push(Check {
            name: "build.matches_promoted_artifact",
            ok,
            detail,
        });
    }

    // --- discovery ---------------------------------------------------------
    let discovery: Value = match client
        .get(format!("{base}/.well-known/openid-configuration"))
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => match resp.json::<Value>().await {
            Ok(doc) => doc,
            Err(err) => {
                checks.push(Check {
                    name: "discovery.parse",
                    ok: false,
                    detail: err.to_string(),
                });
                return checks;
            }
        },
        Ok(resp) => {
            checks.push(Check {
                name: "discovery.status",
                ok: false,
                detail: format!("HTTP {}", resp.status()),
            });
            return checks;
        }
        Err(err) => {
            checks.push(Check {
                name: "discovery.reachable",
                ok: false,
                detail: err.to_string(),
            });
            return checks;
        }
    };

    let issuer = discovery["issuer"].as_str().unwrap_or_default().to_owned();
    checks.push(Check {
        name: "discovery.issuer",
        ok: issuer == base,
        detail: format!("issuer={issuer} expected={base}"),
    });
    let alg_supported = discovery["id_token_signing_alg_values_supported"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>())
        .unwrap_or_default();
    checks.push(Check {
        name: "discovery.rs256_only",
        ok: alg_supported == vec!["RS256"],
        detail: format!("{alg_supported:?}"),
    });
    checks.push(Check {
        name: "discovery.s256_pkce",
        ok: discovery["code_challenge_methods_supported"]
            .as_array()
            .map(|a| a.iter().filter_map(|v| v.as_str()).any(|s| s == "S256"))
            .unwrap_or(false),
        detail: String::new(),
    });
    checks.push(Check {
        name: "discovery.no_userinfo_v1",
        ok: discovery.get("userinfo_endpoint").is_none(),
        detail: "Rev 2 D5: no /userinfo in v1".to_owned(),
    });
    checks.push(Check {
        name: "discovery.iss_parameter",
        ok: discovery["authorization_response_iss_parameter_supported"] == Value::Bool(true),
        detail: "RFC 9207 (T3)".to_owned(),
    });

    // --- JWKS + ETag revalidation -----------------------------------------
    let jwks_resp = client
        .get(format!("{base}/.well-known/jwks.json"))
        .send()
        .await;
    match jwks_resp {
        Ok(resp) if resp.status().is_success() => {
            let etag = resp
                .headers()
                .get(reqwest::header::ETAG)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let cache = resp
                .headers()
                .get(reqwest::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let body: Value = resp.json::<Value>().await.unwrap_or_default();
            let keys = body["keys"].as_array().map(|a| a.len()).unwrap_or(0);
            let kids_have_kid = body["keys"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .all(|k| k["kid"].as_str().map(|s| !s.is_empty()).unwrap_or(false))
                })
                .unwrap_or(false);
            checks.push(Check {
                name: "jwks.served_with_kid",
                ok: keys > 0 && kids_have_kid,
                detail: format!("{keys} key(s)"),
            });
            checks.push(Check {
                name: "jwks.cache_headers",
                ok: etag.is_some()
                    && cache
                        .as_deref()
                        .map(|c| c.contains("max-age=900"))
                        .unwrap_or(false),
                detail: format!("etag={etag:?} cache={cache:?}"),
            });
            // Both outcomes recorded (audit 2026-11-15 #7): a JWKS without
            // an ETag fails this check instead of skipping it.
            let revalidated = match &etag {
                Some(etag) => client
                    .get(format!("{base}/.well-known/jwks.json"))
                    .header(reqwest::header::IF_NONE_MATCH, etag)
                    .send()
                    .await
                    .map(|r| r.status())
                    .unwrap_or(reqwest::StatusCode::SERVICE_UNAVAILABLE),
                None => reqwest::StatusCode::SERVICE_UNAVAILABLE,
            };
            checks.push(Check {
                name: "jwks.etag_304",
                ok: revalidated == reqwest::StatusCode::NOT_MODIFIED,
                detail: if etag.is_some() {
                    format!("status={revalidated}")
                } else {
                    "no ETag served".to_owned()
                },
            });
        }
        Ok(resp) => checks.push(Check {
            name: "jwks.status",
            ok: false,
            detail: format!("HTTP {}", resp.status()),
        }),
        Err(err) => checks.push(Check {
            name: "jwks.reachable",
            ok: false,
            detail: err.to_string(),
        }),
    }

    // --- /authorize pre-auth behavior --------------------------------------
    let challenge = b64url(&sha256(
        "smoke-verifier-smoke-verifier-smoke-verifier-smoke-01",
    ));
    // The bounce fixture must be a REGISTERED (client_id, redirect_uri) pair:
    // exact redirect match (§4.9 item 2) refuses unregistered redirects with a
    // 400 before the login bounce is ever reached. Prefer the --client-id /
    // --redirect-uri probe registration; the historical smoke-probe fixtures
    // only work when registered verbatim.
    let bounce_client = target
        .client_id
        .clone()
        .unwrap_or_else(|| "smoke-probe".to_owned());
    let bounce_redirect = target
        .redirect_uri
        .clone()
        .unwrap_or_else(|| "https://smoke.invalid/callback".to_owned());
    let valid_params = format!(
        "response_type=code&client_id={}&redirect_uri={}&scope=openid&state=smoke-state-0000001&nonce=smoke-nonce-000001&code_challenge={challenge}&code_challenge_method=S256",
        autq::util::percent_encode_component(&bounce_client),
        autq::util::percent_encode_component(&bounce_redirect),
    );
    let bounce = client
        .get(format!("{base}/authorize?{valid_params}"))
        .send()
        .await
        .ok()
        .map(|r| {
            let loc = r
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let status = r.status();
            (status, loc)
        });
    match bounce {
        Some((status, loc)) => {
            let is_login_bounce = status.as_u16() == 302 || status.as_u16() == 303;
            let carries_query = loc
                .as_deref()
                .map(|l| l.contains("continue=%2Fauthorize"))
                .unwrap_or(false);
            checks.push(Check {
                name: "authorize.login_bounce_preserves_request",
                ok: is_login_bounce && carries_query,
                detail: format!("status={status} loc={loc:?}"),
            });
        }
        None => checks.push(Check {
            name: "authorize.reachable",
            ok: false,
            detail: "request failed".to_owned(),
        }),
    }

    // Unknown client → 400, NOT a redirect (no redirect to unvalidated URI).
    // Both outcomes recorded (audit 2026-11-15 #7): a transport error is a
    // failed Check, never a skipped one.
    let unknown = client
        .get(format!(
            "{base}/authorize?response_type=code&client_id=ghost&redirect_uri={}&scope=openid",
            autq::util::percent_encode_component("https://x.invalid/cb")
        ))
        .send()
        .await;
    let (ok, detail) = match &unknown {
        Ok(resp) => (
            resp.status().as_u16() == 400,
            format!("status={}", resp.status()),
        ),
        Err(err) => (false, err.to_string()),
    };
    checks.push(Check {
        name: "authorize.unknown_client_400",
        ok,
        detail,
    });

    // --- probe-client checks (optional; needs a registered probe RP) -------
    if let (Some(client_id), Some(redirect_uri)) = (&target.client_id, &target.redirect_uri) {
        // Local helper: one authorize probe appended to `checks`, with both
        // outcomes recorded (audit 2026-11-15 #7).
        macro_rules! run {
            ($params:expr, $name:expr, $expect:expr) => {{
                let resp = client
                    .get(format!("{base}/authorize?{}", $params))
                    .send()
                    .await
                    .ok()
                    .map(|r| {
                        let loc = r
                            .headers()
                            .get(reqwest::header::LOCATION)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        (r.status(), loc)
                    });
                let (ok, detail) = match resp {
                    Some((status, loc)) => {
                        let hit = loc.as_deref().map(|l| l.contains($expect)).unwrap_or(false);
                        (hit, format!("status={status} loc={loc:?}"))
                    }
                    None => (false, "request failed".to_owned()),
                };
                checks.push(Check {
                    name: $name,
                    ok,
                    detail,
                });
            }};
        }
        let p = |extra: &str| {
            format!(
                "response_type=code&client_id={}&redirect_uri={}&scope=openid{}",
                autq::util::percent_encode_component(client_id),
                autq::util::percent_encode_component(redirect_uri),
                extra
            )
        };
        // Exact redirect match (§4.9 item 2): prefix must be refused as 400.
        let evil = format!(
            "response_type=code&client_id={}&redirect_uri={}&scope=openid",
            autq::util::percent_encode_component(client_id),
            autq::util::percent_encode_component(&format!("{redirect_uri}.evil"))
        );
        let resp = client.get(format!("{base}/authorize?{evil}")).send().await;
        let (ok, detail) = match &resp {
            Ok(resp) => (
                resp.status().as_u16() == 400,
                format!("status={}", resp.status()),
            ),
            Err(err) => (false, err.to_string()),
        };
        checks.push(Check {
            name: "authorize.exact_redirect_match",
            ok,
            detail,
        });
        // PKCE plain rejected (T1).
        run!(
            p("&state=smoke-state-0000001&nonce=smoke-nonce-000001&code_challenge=plainchallenge00000000000000000000000&code_challenge_method=plain"),
            "authorize.pkce_plain_rejected",
            "error=invalid_request"
        );
        // Missing nonce (D6).
        run!(
            p(&format!(
                "&state=smoke-state-0000001&code_challenge={challenge}&code_challenge_method=S256"
            )),
            "authorize.nonce_required",
            "error=invalid_request"
        );
        // Missing state (T2/T3).
        run!(
            p(&format!(
                "&nonce=smoke-nonce-000001&code_challenge={challenge}&code_challenge_method=S256"
            )),
            "authorize.state_required",
            "error=invalid_request"
        );
    }

    checks
}

fn finish(checks: &[Check], scheduled: usize) -> ! {
    let mut failed = 0;
    for check in checks {
        if !check.ok {
            failed += 1;
        }
        let marker = if check.ok { "PASS" } else { "FAIL" };
        println!("{marker}  {}  {}", check.name, check.detail);
    }
    println!("---");
    println!("{}/{scheduled} checks, {failed} failed", checks.len());
    // Fail-closed tally (audit 2026-11-15 #7): fewer checks than scheduled
    // means probes were skipped — a partially-run gate is never green.
    if checks.len() < scheduled {
        eprintln!("{scheduled} checks scheduled, only {} ran", checks.len());
        std::process::exit(1);
    }
    std::process::exit(if failed == 0 { 0 } else { 1 });
}

fn b64url(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

fn sha256(data: &str) -> [u8; 32] {
    let mut hasher = <sha2::Sha256 as Digest>::new();
    hasher.update(data.as_bytes());
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    #![allow(clippy::expect_used)]
    use super::*;

    #[test]
    fn scheduled_total_counts_every_probe() {
        let bare = ProbeTarget {
            client_id: None,
            redirect_uri: None,
            expected_build: None,
        };
        assert_eq!(scheduled_total(&bare), 10);
        let probe_client = ProbeTarget {
            client_id: Some("c".into()),
            redirect_uri: Some("r".into()),
            expected_build: None,
        };
        assert_eq!(scheduled_total(&probe_client), 14);
        let with_build = ProbeTarget {
            client_id: Some("c".into()),
            redirect_uri: Some("r".into()),
            expected_build: Some("abc".into()),
        };
        assert_eq!(scheduled_total(&with_build), 15);
    }

    #[test]
    fn build_check_fails_closed_on_absent_unknown_or_mismatch() {
        // Audit 2026-11-15 #6: the verdict binds to the artifact.
        assert!(evaluate_build(&serde_json::json!({ "build": "abc123" }), "abc123").0);
        assert!(
            !evaluate_build(&serde_json::json!({}), "abc123").0,
            "absent"
        );
        assert!(
            !evaluate_build(&serde_json::json!({ "build": "unknown" }), "abc123").0,
            "unstamped binary"
        );
        assert!(
            !evaluate_build(&serde_json::json!({ "build": "different" }), "abc123").0,
            "mismatch"
        );
        assert!(!evaluate_build(&serde_json::json!({ "build": null }), "abc123").0);
    }

    /// A raw-HTTP mock deployment that serves discovery/JWKS/the first
    /// /authorize bounce, then closes every later /authorize connection
    /// without a response — the audit's transport-fault scenario (agents/
    /// v3-smoke-silent-skip). Before the fix the prober printed "9 checks,
    /// 0 failed" and exited 0; now every dropped probe is a failed Check
    /// and the tally still equals the schedule.
    #[tokio::test]
    async fn transport_errors_are_failed_checks_not_skips() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let base_for_server = base.clone();
        let server = tokio::spawn(async move {
            let authorize_bounces = std::sync::atomic::AtomicUsize::new(0);
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                use tokio::io::AsyncReadExt;
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = head.split_whitespace().nth(1).unwrap_or("").to_owned();
                let if_none_match = head.to_ascii_lowercase().contains("if-none-match");
                let response = if path.starts_with("/.well-known/openid-configuration") {
                    let doc = format!(
                        r#"{{"issuer":"{base_for_server}","id_token_signing_alg_values_supported":["RS256"],"code_challenge_methods_supported":["S256"],"authorization_response_iss_parameter_supported":true}}"#
                    );
                    http_response("200 OK", &doc, &[])
                } else if path.starts_with("/.well-known/jwks.json") {
                    if if_none_match {
                        http_response("304 Not Modified", "", &[("ETag", "\"mock-etag\"")])
                    } else {
                        http_response(
                            "200 OK",
                            r#"{"keys":[{"kid":"mock-kid","kty":"RSA"}]}"#,
                            &[("ETag", "\"mock-etag\""), ("Cache-Control", "max-age=900")],
                        )
                    }
                } else if path.starts_with("/authorize") {
                    // Exactly one successful bounce, then close-without-
                    // response on every later authorize probe.
                    if authorize_bounces.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                        http_response(
                            "302 Found",
                            "",
                            &[("Location", "/login?continue=%2Fauthorize")],
                        )
                    } else {
                        drop(sock); // transport fault: no response at all
                        continue;
                    }
                } else {
                    http_response("200 OK", "{}", &[])
                };
                use tokio::io::AsyncWriteExt;
                let _ = sock.write_all(response.as_bytes()).await;
                // `sock` drops at iteration end: every response closes the
                // connection, so the prober opens a fresh one per probe.
            }
        });

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let target = ProbeTarget {
            client_id: Some("smoke-probe".into()),
            redirect_uri: Some("http://127.0.0.1:0/callback".into()),
            expected_build: None,
        };
        let checks = run_checks(&client, &base, &target).await;

        assert_eq!(
            checks.len(),
            scheduled_total(&target),
            "tally always equals the schedule — nothing silently skipped: {checks:?}"
        );
        let failed: Vec<_> = checks.iter().filter(|c| !c.ok).collect();
        assert_eq!(
            failed.len(),
            5,
            "the five dropped authorize probes must be failed checks: {failed:?}"
        );
        assert!(
            failed.iter().all(|c| c.name.starts_with("authorize.")),
            "only the connection-dropped probes fail"
        );
        server.abort();
    }

    fn http_response(status: &str, body: &str, headers: &[(&str, &str)]) -> String {
        let mut out = format!("HTTP/1.1 {status}\r\n");
        for (name, value) in headers {
            out.push_str(&format!("{name}: {value}\r\n"));
        }
        out.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
        out
    }
}
