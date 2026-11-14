//! `autq-smoke` — the A8 promotion-gate prober (§4.3 conformance subset,
//! runbook-not-workflow per Appendix B).
//!
//! Run against a LIVE deployment (staging before any production promotion):
//!
//! ```sh
//! autq-smoke --base-url https://autq-staging.ahaqqu.com
//! ```
//!
//! Checks, all unauthenticated (no identity is created or touched):
//! 1. discovery: issuer/endpoints/algorithms/S256/iss-parameter flag
//! 2. JWKS: served with kid, ETag + Cache-Control, If-None-Match → 304
//! 3. /authorize: unauthenticated bounce to /login carrying the raw query;
//!    unknown client → 400 (no redirect to unvalidated URI)
//! 4. PKCE `plain` rejection, missing-`nonce`/`state` rejection, and
//!    exact-redirect-match — reachable with an optionally registered probe
//!    client (`--client-id`/`--redirect-uri`; register once via the sealed
//!    admin path per docs/STAGING.md)
//!
//! Exit code 0 = all green (the promotion gate). The interactive
//! Google-leg full flow lives in `scripts/smoke/smoke.mjs` (Playwright);
//! both must be green per docs/DEPLOY.md hard gates.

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
}

struct Check {
    name: &'static str,
    ok: bool,
    detail: String,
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
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .expect("http client");

    let mut checks: Vec<Check> = Vec::new();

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
                finish(&checks);
            }
        },
        Ok(resp) => {
            checks.push(Check {
                name: "discovery.status",
                ok: false,
                detail: format!("HTTP {}", resp.status()),
            });
            finish(&checks);
        }
        Err(err) => {
            checks.push(Check {
                name: "discovery.reachable",
                ok: false,
                detail: err.to_string(),
            });
            finish(&checks);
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
            if let Some(etag) = etag {
                let revalidated = client
                    .get(format!("{base}/.well-known/jwks.json"))
                    .header(reqwest::header::IF_NONE_MATCH, etag)
                    .send()
                    .await
                    .map(|r| r.status());
                checks.push(Check {
                    name: "jwks.etag_304",
                    ok: revalidated
                        .map(|s| s == reqwest::StatusCode::NOT_MODIFIED)
                        .unwrap_or(false),
                    detail: String::new(),
                });
            }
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
    let bounce_client = args
        .client_id
        .clone()
        .unwrap_or_else(|| "smoke-probe".to_owned());
    let bounce_redirect = args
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
    let unknown = client
        .get(format!(
            "{base}/authorize?response_type=code&client_id=ghost&redirect_uri={}&scope=openid",
            autq::util::percent_encode_component("https://x.invalid/cb")
        ))
        .send()
        .await;
    if let Ok(resp) = unknown {
        checks.push(Check {
            name: "authorize.unknown_client_400",
            ok: resp.status().as_u16() == 400,
            detail: format!("status={}", resp.status()),
        });
    }

    // --- probe-client checks (optional; needs a registered probe RP) -------
    if let (Some(client_id), Some(redirect_uri)) = (&args.client_id, &args.redirect_uri) {
        // Local helper: one authorize probe appended to `checks`.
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
                if let Some((status, loc)) = resp {
                    let hit = loc.as_deref().map(|l| l.contains($expect)).unwrap_or(false);
                    checks.push(Check {
                        name: $name,
                        ok: hit,
                        detail: format!("status={status} loc={loc:?}"),
                    });
                }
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
        if let Ok(resp) = resp {
            checks.push(Check {
                name: "authorize.exact_redirect_match",
                ok: resp.status().as_u16() == 400,
                detail: format!("status={}", resp.status()),
            });
        }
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

    finish(&checks);
}

fn finish(checks: &[Check]) -> ! {
    let mut failed = 0;
    for check in checks {
        if !check.ok {
            failed += 1;
        }
        let marker = if check.ok { "PASS" } else { "FAIL" };
        println!("{marker}  {}  {}", check.name, check.detail);
    }
    println!("---");
    println!("{} checks, {failed} failed", checks.len());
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
