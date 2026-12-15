# Decision log

Rev 2's review pass (#10) recorded its deltas as `D<n>` citations inline in
docs and code comments, with no registry — an audit could not answer "what
is D8?" without grepping. This file is that registry (audit 2026-11-15,
St8). Each entry states the decision and where it binds; the citing site is
the normative text, this file is the index. New deltas append here; entries
are never rewritten — the one exception is a dated in-place revision when a
later PR changes what a decision holds, cited in the row itself (D5, rev.
2026-11-29, #49/#50).

| ID | Decision | Where it binds |
|----|----------|----------------|
| D5 | rev. 2026-11-29 (#49/#50): no `/userinfo`, no refresh token in v1; the authorization-code token response (OIDC Core §3.1.3.3, RFC 6749 §5.1) returns the ID token beside an opaque bearer `access_token` (`token_type: "Bearer"`, `expires_in` = 300 = the ID-token TTL, `scope` echoes the grant) — 32 random bytes, base64url, minted per issuance, never stored or logged, not a JWT; nothing verifies or consumes it in v1, it is reserved for the future userinfo/API surface; no `at_hash` is emitted (OPTIONAL for the code flow per OIDC Core §3.1.3.6) | `src/routes/discovery.rs:3`, `src/oidc/token.rs:3`, `src/routes/token_authcode.rs:7`, `README.md` (OIDC surface), `src/bin/autq-smoke.rs:216` |
| D6 | `nonce` required at `/authorize` and echoed into the ID token | `src/routes/authorize.rs:86`, `src/oidc/token.rs` (claims) |
| D8 | Staging and production never share key material, the `oidc_keys` table, the database, the admin token, or the Google client | `docs/STAGING.md`, `docs/DEPLOY.md:113`, `docs/RUNBOOK-key-rotation.md` |
| D10 | Production/staging session cookies use the `__Host-` prefix (browser-enforced host-only + Secure + Path=/) | `src/config.rs` (cookie defaults), EA §4.5 |
| D11 | Email is never the identity join key — `google_subject` is; email reassignment must not become a takeover primitive | `src/store/users.rs:3`, EA §4.6 |
| D12 | Deletion purges the canonical identity and tombstones the `google_subject → sub` mapping; a returning account is issued a new `sub`, never the old one | `src/store/deletions.rs:1-9`, `src/routes/admin_purge.rs:1`, `src/store/users.rs:28` |
| D14 | Service clients authenticate via `private_key_jwt` (preferred) against a registered public JWK; `client_secret_basic` is the documented compatibility fallback, never the default | `src/oidc/client_auth.rs:1`, `src/routes/admin.rs:44`, `src/store/clients.rs:43`, `src/routes/admin_validate.rs:31` |
| D16 | Runbooks and incident responses state their honest limits explicitly | `docs/RUNBOOK-account-deletion.md:36,56` |
| D18 | Disk is the box's constraint — the capacity envelope (§4.12) and disk alerting are first-class monitoring | `docs/DEPLOY.md:81` |
| D19 | Signing keys are never in backups; a lost key is a forced rotation, and the restore drill exercises exactly that path | `docs/DEPLOY.md:43,101,109`, `docs/RUNBOOK-restore-drill.md:14,39`, `docs/RUNBOOK-key-rotation.md:61` |

## Superseded surface deltas (recorded here, patched into EA §4.3)

- No `GET /userinfo` (D5) — EA §4.3's original row is withdrawn.
- Logout is `POST /logout`, session-id-destroying; RP-initiated logout
  (`id_token_hint`/`post_logout_redirect_uri`) is deferred.
