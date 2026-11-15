//! `authorization_code` grant (§4.3, A3):
//! - Codes are consumed **transactionally** with an affected-row-count check
//!   — the single-use marker is only safe flipped inside the issuance
//!   transaction (§4.9 item 13, T1: replay rejected).
//! - PKCE S256 verified against the stored challenge (`plain` can never get
//!   this far — it is rejected at /authorize).
//! - Interactive clients receive the **ID token only** (D5): no access
//!   token, no refresh token; the RP mints its own local session from it.

use std::collections::HashMap;
use std::sync::Arc;

use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;

use crate::audit::{record, AuditEvent, ACTOR_SYSTEM, RESULT_DENIED, RESULT_ERROR, RESULT_OK};
use crate::oidc::pkce;
use crate::oidc::token;
use crate::routes::token::token_error;
use crate::state::AppState;
use crate::store;

pub async fn grant(
    state: Arc<AppState>,
    headers: &HeaderMap,
    form: HashMap<String, String>,
) -> Response {
    let deny =
        |code: &str, description: &str| token_error(StatusCode::BAD_REQUEST, code, description);

    // Interactive clients are public: client_id in the form, no secret. An
    // Authorization header means the RP is trying to authenticate — reject
    // instead of silently ignoring the credentials (they would otherwise
    // leak on every token request for nothing).
    if headers.get(header::AUTHORIZATION).is_some() {
        return deny("invalid_request", "public clients must not authenticate");
    }
    if form.contains_key("client_secret") {
        return deny(
            "invalid_request",
            "public clients must not send a client secret",
        );
    }
    let Some(raw_code) = form.get("code").cloned() else {
        return deny("invalid_request", "code is required");
    };
    let Some(client_id) = form.get("client_id").cloned() else {
        return deny("invalid_request", "client_id is required");
    };
    let Some(code_verifier) = form.get("code_verifier").cloned() else {
        return deny("invalid_request", "code_verifier is required (PKCE)");
    };

    let Some(client) = store::clients::find(&state.pool, &client_id)
        .await
        .ok()
        .flatten()
    else {
        return deny("invalid_client", "unknown client_id");
    };
    if client.revoked || client.is_service() {
        // Revoked rows are dead to every grant (§4.7 item 4); service
        // clients authenticate via client_credentials (A6), not this grant.
        return deny("invalid_client", "client not permitted for this grant");
    }

    let code_hash = store::codes::code_hash_of(&raw_code);
    let Some(code) = store::codes::find(&state.pool, &code_hash)
        .await
        .ok()
        .flatten()
    else {
        return deny("invalid_grant", "unknown code");
    };

    // Every mismatch is the same opaque error (fail closed, no oracle).
    let now = crate::util::time::now_unix() as i64;
    if code.consumed != 0 {
        record_replay(&state, &client_id).await;
        return deny("invalid_grant", "code already used");
    }
    if code.expires_at < now {
        return deny("invalid_grant", "code expired");
    }
    if code.client_id != client.client_id {
        return deny("invalid_grant", "code was issued to another client");
    }
    let redirect_uri = form.get("redirect_uri").cloned().unwrap_or_default();
    if redirect_uri != code.redirect_uri {
        return deny("invalid_grant", "redirect_uri mismatch");
    }
    if !pkce::verify_s256(&code.pkce_challenge, &code_verifier) {
        return deny("invalid_grant", "PKCE verification failed");
    }

    // Consume-and-issue in one transaction (§4.9 item 13): the verdict is
    // atomic on both state bits (single-use AND expiry); a racing replay
    // loses here. The outcome names the audit reason — never assumed (§4.9.5).
    let outcome = match consume_and_issue(&state, &code_hash, &code).await {
        Ok(outcome) => outcome,
        Err(err) => {
            tracing::error!(error = %err, "token issuance failed");
            record(
                &state,
                AuditEvent {
                    actor: ACTOR_SYSTEM,
                    action: "token.issue",
                    client_id: Some(client.client_id.as_str()),
                    subject: Some(code.subject.as_str()),
                    ip: None,
                    result: RESULT_ERROR,
                    detail: Some(serde_json::json!({ "reason": "issuance_error" })),
                },
            )
            .await;
            return token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "token issuance failed",
            );
        }
    };
    match outcome {
        IssueOutcome::Issued { id_token, ttl } => {
            record(
                &state,
                AuditEvent {
                    actor: ACTOR_SYSTEM,
                    action: "token.issue",
                    client_id: Some(client.client_id.as_str()),
                    subject: Some(code.subject.as_str()),
                    ip: None,
                    result: RESULT_OK,
                    detail: Some(serde_json::json!({ "scope": code.scope, "ttl": ttl })),
                },
            )
            .await;
            (
                StatusCode::OK,
                [(header::CACHE_CONTROL, "no-store")],
                Json(serde_json::json!({
                    "id_token": id_token,
                    "expires_in": ttl,
                    "scope": code.scope,
                })),
            )
                .into_response()
        }
        IssueOutcome::Replay => {
            record_replay(&state, &client_id).await;
            deny("invalid_grant", "code already used")
        }
        IssueOutcome::Expired => deny("invalid_grant", "code expired"),
        IssueOutcome::IdentityGone => {
            // Purged between /authorize and /token (A10 cascade): an
            // identity lifecycle event is not a replay (audit L2).
            record(
                &state,
                AuditEvent {
                    actor: ACTOR_SYSTEM,
                    action: "token.issue",
                    client_id: Some(client.client_id.as_str()),
                    subject: Some(code.subject.as_str()),
                    ip: None,
                    result: RESULT_DENIED,
                    detail: Some(serde_json::json!({ "reason": "identity_purged" })),
                },
            )
            .await;
            deny("invalid_grant", "code is no longer valid")
        }
        IssueOutcome::NoSigningKey => {
            // Unreachable post-boot (no reload path; /authorize refuses an
            // empty keyring) — defense-in-depth, our fault not the RP's.
            tracing::error!("keyring empty at /token; refusing issuance");
            record(
                &state,
                AuditEvent {
                    actor: ACTOR_SYSTEM,
                    action: "token.issue",
                    client_id: Some(client.client_id.as_str()),
                    subject: Some(code.subject.as_str()),
                    ip: None,
                    result: RESULT_ERROR,
                    detail: Some(serde_json::json!({ "reason": "keyring_empty" })),
                },
            )
            .await;
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "token issuance failed",
            )
        }
    }
}

/// What the consume-and-issue transaction decided. One variant per cause, so
/// the audit reason and the response are derived, never guessed (L2).
enum IssueOutcome {
    Issued {
        id_token: String,
        ttl: u64,
    },
    /// Lost the verdict to a racing replay (another request consumed first).
    Replay,
    /// Lost the verdict to expiry: TTL lapsed between fast-path check and tx (L1).
    Expired,
    /// Identity purged between /authorize and /token; the code is NOT burned.
    IdentityGone,
    /// Keyring empty — unreachable post-boot; defense-in-depth only.
    NoSigningKey,
}

/// The transactional consume + ID token mint.
///
/// The transaction exists to make `consumed=1` atomic with the decision to
/// issue (§4.9 item 13): if the mint fails after the commit, the code is
/// burned with no token — fail closed, the user simply signs in again.
async fn consume_and_issue(
    state: &AppState,
    code_hash: &str,
    code: &store::codes::AuthCode,
) -> crate::error::AppResult<IssueOutcome> {
    // Lookups happen before the transaction: the pool is small and a query
    // inside an open transaction would contend for it (single-writer box).
    let Some(user) = store::users::by_sub(&state.pool, &code.subject).await? else {
        // Identity purged between authorize and token: fail closed without
        // burning the code — the audit names this cause (L2).
        return Ok(IssueOutcome::IdentityGone);
    };
    let Some(key) = state.config.keyring.signing() else {
        return Ok(IssueOutcome::NoSigningKey);
    };
    let now = crate::util::time::now_unix() as i64;
    let won = {
        let mut tx = state.pool.begin().await?;
        let won = store::codes::consume_in_tx(&mut tx, code_hash, now).await?;
        if won {
            tx.commit().await?;
        }
        // On a lost verdict the tx drops uncommitted — it wrote nothing —
        // and the connection returns to the pool BEFORE the classify read
        // below: the pool is single-writer, and reading inside the open
        // transaction would wait on ourselves (found by the concurrency
        // test, audit 2026-11-15 L3).
        won
    };
    if !won {
        return classify_lost_verdict(&state.pool, code_hash).await;
    }
    let (id_token, ttl) = token::mint_id_token(
        key,
        token::MintParams {
            issuer: &state.config.public_url,
            client_id: &code.client_id,
            subject: &user.sub,
            email: &user.email,
            email_verified: true,
            name: user.name.as_deref(),
            picture: user.picture.as_deref(),
            nonce: code.nonce.as_deref(),
            auth_time: code.auth_time.max(0) as u64,
        },
    )?;
    Ok(IssueOutcome::Issued { id_token, ttl })
}

/// The atomic verdict failed: read the row back — `consumed = 1` names a
/// racing replay; an unconsumed row can only have failed the expiry half.
async fn classify_lost_verdict(
    pool: &sqlx::SqlitePool,
    code_hash: &str,
) -> crate::error::AppResult<IssueOutcome> {
    let row: Option<(i64,)> = sqlx::query_as("SELECT consumed FROM auth_codes WHERE code_hash = ?")
        .bind(code_hash)
        .fetch_optional(pool)
        .await?;
    Ok(match row {
        Some((consumed,)) if consumed != 0 => IssueOutcome::Replay,
        _ => IssueOutcome::Expired,
    })
}

async fn record_replay(state: &Arc<AppState>, client_id: &str) {
    record(
        state,
        AuditEvent {
            actor: ACTOR_SYSTEM,
            action: "token.issue",
            client_id: Some(client_id),
            subject: None,
            ip: None,
            result: RESULT_DENIED,
            detail: Some(serde_json::json!({ "reason": "code_replay" })),
        },
    )
    .await;
}
