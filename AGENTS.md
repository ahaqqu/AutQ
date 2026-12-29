# AGENTS.md — working rules for AutQ

AutQ is the central identity provider (OIDC) for the ahaqqu.com fleet: Google
sign-in in exactly one place, SSO by redirects, RS256 ID/service tokens.
**Design authority: `docs/ENTERPRISE_ARCHITECTURE.md`** — read it before
touching protocol code. The historical Hono/Better-Auth/Workers tickets
(#1–#8) are superseded by the A1–A10 ticket set in that document (§7.1,
Appendix B); each implementation PR closes the T-ticket it supersedes.

## Stack (decided, do not relitigate in code review)

- Rust, `axum` + `tokio` + `tower`/`tower-http`, `sqlx` with SQLite (WAL),
  `jsonwebtoken` (RS256), `openidconnect` (Google upstream leg only),
  `tower-sessions`, `tracing` (JSON), `governor` (rate limits, A9).
- Single binary, systemd service on the VPS (DokumenQ pattern). Scale up,
  never out (§4.13).

## Hard rules

1. **Fail closed.** Expired/consumed/unknown-`kid`/wrong-`aud`/wrong-redirect
   → reject + audit. No silent fallbacks anywhere (§4.9 item 1).
2. **Secrets never enter the repo or the process environment.** Values come
   from `AUTQ_*_FILE` files (0600, `LoadCredential=` on the VPS). Tests use
   synthetic fixtures only (§4.9 items 7, 16).
3. **Structured JSON logging through `tracing` only.** No `println!` in
   lib/route code, no ad-hoc stdout (pre-subscriber CLI output — `autq
   keygen`, `autq-smoke` — is exempt; main.rs documents the boundary).
   `subject_tag` (truncated HMAC) in the audit log, never a raw `sub`
   (§4.9 item 5).
4. **Append-only audit.** `audit_log` rows are inserted, never updated or
   deleted (§4.8).
5. **Protocol-state invariants** (§4.9 items 10–14): PKCE S256 required
   (`plain` rejected), `nonce` required and echoed, RFC 9207 `iss` in
   authorize responses, exact redirect-URI match (no prefixes), authorization
   codes consumed transactionally (affected-row-count check, no
   read-then-write), session identifier rotated at login, sliding refresh
   bounded by an absolute cap.
6. **Validation at every external boundary** — first-party validators in
   `routes/admin_validate.rs` (the `garde`/`Valibot` intent, no validator
   crate).
7. **Files stay small and auditable** — target ≤ 300 lines per file in
   `src/` (integration tests and CLI bins are exempt); the whole protocol
   core should fit in a reviewable diff.
8. **Dependencies stay lean.** Direct deps grouped: web (axum/tower*),
   db (sqlx), crypto/JWT (jsonwebtoken, sha2, hmac, rsa), OIDC client
   (openidconnect), sessions (tower-sessions*), observability (tracing*),
   rate limiting (governor), config (clap/serde), encoding (base64,
   getrandom), http client (reqwest), errors (thiserror),
   time (`time`, `serde_json`). Adding a new direct dep needs a sentence of
   justification in the PR.

## Test seam (§3)

- In-process route tests: the real router via `tower::ServiceExt::oneshot`
  against real SQLite (shared-cache memory) — `tests/support/mod.rs`.
- The Google upstream leg is the only mocked boundary in tests (local mock
  IdP serving discovery/JWKS/token), never AutQ's own protocol core.
- Security properties get explicit tests: a token signed by AutQ verifies
  against the published JWKS; tampered tokens, `state` mismatch, `nonce`
  mismatch, code replay, PKCE `plain`, wrong `aud` are all rejected
  (§4.3 conformance subset, A8).

## Deploy verification (agent-run — never handed back to the owner)

Shipping a build is not done until it is proven live. After any merge that
reaches staging (`deploy-staging.yml`) or production (`promote-prod.yml`),
the agent verifies the rollout itself:

1. Watch the workflow to green (`gh run watch`), then `curl <host>/healthz`
   and require `build` == the merged SHA (the §8 artifact binding).
2. Gate 2 runs in CI for both hosts; if a host was not covered by that
   exact build, run `autq-smoke --base-url <host> --expected-build <sha>`
   directly.
3. Gate 3 runs **locally, on the owner's machine** (never from CI —
   see `scripts/smoke/README.md`), credential-free from the warm profile,
   **against staging only**:
   `SMOKE_FIXED_PORT=8989 node scripts/smoke/smoke.mjs --base-url
   https://autq-staging.ahaqqu.com`. It types nothing and aborts cleanly
   if the `~/.cache/autq-smoke-profile` session has died; the only owner
   step is the one-time attended re-warm (`SMOKE_HEADED=1`). Production is
   verified by the Gate 2 prober and `/healthz` `build` (steps 1–2); no
   localhost callback is registered in production, so Gate 3 never runs
   against it.
4. Report outcomes with evidence (exit code, check tallies). A red or
   skipped gate is never "done"; production promotion is never dispatched
   while staging's binding gate is red, and a failed rollout is reported
   with the journal/log line that names the cause, not a guess.

## PR discipline

- Stacked PRs, one A-ticket each; the PR body states what superseded
  T-ticket it closes and cites the § of the architecture doc it implements.
- `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings` and
  `cargo test` must be green before push (CI enforces).
