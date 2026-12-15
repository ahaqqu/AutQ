# AutQ

The central identity provider (OIDC) for the ahaqqu.com fleet: one place that
authenticates a person via Google and lets every app recognize that
authentication — sign in once, be signed in across the family of apps.

- **Design authority**: [`docs/ENTERPRISE_ARCHITECTURE.md`](docs/ENTERPRISE_ARCHITECTURE.md)
  (a standalone Rust service on the VPS — the owner-approved stack; the
  historical Cloudflare Workers tickets #2–#8 are superseded by A1–A10, see
  that document's §7.1 and Appendix B).
- **Trust model**: "AutQ authenticates, apps authorize." AutQ owns canonical
  identity, the Google credential, the SSO session, and client registration;
  every app keeps its own local session and authorizes locally. AutQ is
  consulted only at login — a downed AutQ blocks new logins, nothing else.

## Status

| Ticket | Scope | State |
|---|---|---|
| A1 | Rust scaffold: axum + sqlx/SQLite, `/healthz`, env-file config, JSON logs, audit log | done |
| A2 | Google sign-in + bilingual (en/id) login UI + SSO session cookie | done |
| A3 | OIDC core: `/authorize` + `/token` (PKCE) + discovery + JWKS | done |
| A4 | Client registry (first-party RPs + service clients) | done |
| A5 | Key management: keygen, `kid` rotation with overlap | done |
| A6 | m2m: `client_credentials`, audience-scoped short-TTL tokens | done |
| A7 | VPS deployment: hardened systemd unit, nginx, deploy contract, nightly encrypted backup + hourly production probe, restore drill | done |
| A8 | Staging + login smoke test + OIDC conformance subset gate | done |
| A9 | Hardening: rate limits, CSP/secure headers, audit coverage | done |
| A10 | Account deletion cascade + per-app deletion contract | done |

Promotion to production is gated on the staging smoke (A8):
`docs/STAGING.md` + `docs/DEPLOY.md` § hard gates — the repo conformance
suite, the live `autq-smoke` prober, and the full Playwright login flow
(`scripts/smoke/`) must all be green first; `vps-deploy autq --rollback`
is the fast revert.

## Build and run

```sh
cargo build --release          # single static-ish binary: target/release/autq
target/release/autq keygen --out secrets/signing.pem   # RS256 key, 0600, prints its kid
cargo test                     # in-process route tests against real SQLite
cargo clippy --all-targets -- -D warnings
```

Run (dev):

```sh
cargo run -- serve --env-file ./autq.env
curl -s localhost:8080/healthz
```

### Configuration

Environment variables (an optional `--env-file` pre-loads them; real
environment always wins):

| Variable | Meaning | Default |
|---|---|---|
| `AUTQ_LISTEN` | Listen address (loopback behind nginx in production) | `127.0.0.1:8080` |
| `AUTQ_PUBLIC_URL` | Public origin; becomes the OIDC `iss` | `http://127.0.0.1:8080` |
| `AUTQ_DB_URL` | sqlx SQLite URL | `sqlite://data/autq.db?mode=rwc` |
| `AUTQ_ENV` | `dev` \| `staging` \| `production` — **required**; boot aborts when unset (no silent dev posture) | unset (boot fails) |
| `AUTQ_AUDIT_HMAC_KEY_FILE` | 0600 key file for audit subject tags (32 raw/hex bytes); required in staging/production | unset (ephemeral in dev) |
| `AUTQ_GOOGLE_CLIENT_ID` | Google OAuth client ID (one client for the fleet, §9.9) | unset (sign-in shows "not configured") |
| `AUTQ_GOOGLE_CLIENT_SECRET_FILE` | 0600 file with the Google client secret | unset |
| `AUTQ_GOOGLE_ISSUER` | Upstream issuer URL (tests point this at a mock) | `https://accounts.google.com` |
| `AUTQ_SIGNING_KEY_FILE` | 0600 PKCS#8 RSA private key for RS256 ID tokens (§4.4); single-key mode | unset |
| `AUTQ_KEYS_DIR` | Directory of 0600 `*.pem` signing keys — rotation with overlap (§4.4/A5); newest file signs, all served from JWKS; required (one of the two) in staging/production | unset (OIDC endpoints fail closed in dev) |
| `AUTQ_ADMIN_TOKEN_FILE` | 0600 file with the `/internal/admin` bearer token (A4); unset = admin surface shut | unset |
| `AUTQ_SESSION_COOKIE` | Session cookie name | `__Host-autq_session` (prod/staging), `autq_session` (dev) |
| `AUTQ_SESSION_COOKIE_SECURE` | `Secure` attribute override; accepted values are exactly `true` or `false`, anything else aborts boot | environment default (`true` in prod/staging, `false` in dev) |
| `AUTQ_ALLOW_INSECURE_SESSION_COOKIE` | Explicit escape: `false` cookie `Secure` in staging/production boot-fails without this set to exactly `true` (acknowledged plain-HTTP deployment) | unset |
| `AUTQ_SESSION_TTL_SLIDING_SECS` | Sliding session refresh window | `604800` (7 days) |
| `AUTQ_SESSION_TTL_ABSOLUTE_SECS` | Absolute session lifetime cap (§4.5) | `2592000` (30 days) |
| `AUTQ_RATE_LIMIT_AUTHORIZE_PER_SEC` | Per-IP `/authorize` limit (§4.9 item 3) | `20` |
| `AUTQ_RATE_LIMIT_TOKEN_PER_SEC` | Per-IP `/token` limit | `20` |
| `AUTQ_RATE_LIMIT_LOGIN_PER_SEC` | Per-IP Google-login limit | `5` |
| `AUTQ_RATE_LIMIT_CALLBACK_PER_SEC` | Per-IP Google-callback limit (audit 2026-11-15 #2) | `10` |
| `AUTQ_RATE_LIMIT_JWKS_PER_SEC` | Per-IP JWKS limit (§4.9 item 11) | `50` |

Secrets never live in the environment or the repo (§4.9 item 16): every
secret is a `*_FILE` path pointing at a 0600 file, delivered on the VPS via
systemd `LoadCredential=`. Production deployment (systemd unit, nginx,
backups, staging isolation) lands with A7/A8; the SQLite database is created
and migrated automatically on first boot.

## OIDC surface (A3)

| Endpoint | Notes |
|---|---|
| `GET /.well-known/openid-configuration` | Discovery; RS256, S256 PKCE, RFC 9207 `iss`; no `userinfo_endpoint` in v1 (Rev 2 D5) |
| `GET /.well-known/jwks.json` | Public signing keys with `kid` (RFC 7638 thumbprint) |
| `GET /authorize` | Authorization code; PKCE S256 **required** (`plain` rejected), `nonce` + `state` required, exact redirect match |
| `POST /token` | `authorization_code` grant; transactional single-use codes; ID token (5 min TTL, `nonce` echo) + opaque bearer `access_token` (`token_type: "Bearer"`, `expires_in: 300`, `scope` echo) — no refresh token, no `at_hash` (D5, rev. 2026-11-29) |

Client registration (first-party RPs + service clients) goes through A4's
sealed admin path: `POST /internal/admin/clients` on the loopback interface
with the `AUTQ_ADMIN_TOKEN_FILE` bearer.

## Layout

```
src/            axum app (lib + thin main); modules stay ≤ ~300 lines
src/oidc/       RS256 keys (RFC 7638 kid), PKCE, ID-token minting
migrations/     sqlx migrations, applied at boot
tests/          in-process route tests (oneshot seam) + upstream-IdP mock
docs/           architecture + runbooks
deploy/         systemd/nginx/vps deployment artifacts (A7)
scripts/        smoke + conformance tooling (A8)
```
