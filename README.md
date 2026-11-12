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
| A1 | Rust scaffold: axum + sqlx/SQLite, `/healthz`, env-file config, JSON logs, audit log | this PR |
| A2 | Google sign-in + bilingual (en/id) login UI + SSO session cookie | planned |
| A3 | OIDC core: `/authorize` + `/token` (PKCE) + discovery + JWKS | planned |
| A4 | Client registry (first-party RPs + service clients) | planned |
| A5 | Key management: keygen, `kid` rotation with overlap | planned |
| A6 | m2m: `client_credentials`, audience-scoped short-TTL tokens | planned |
| A7 | VPS deployment: hardened systemd unit, nginx, backups | planned |
| A8 | Staging + login smoke test + OIDC conformance subset gate | planned |
| A9 | Hardening: rate limits, CSP/secure headers, audit coverage | planned |
| A10 | Account deletion cascade + per-app deletion contract | planned |

## Build and run

```sh
cargo build --release          # single static-ish binary: target/release/autq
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
| `AUTQ_ENV` | `dev` \| `staging` \| `production` | `dev` |
| `AUTQ_AUDIT_HMAC_KEY_FILE` | 0600 key file for audit subject tags (32 raw/hex bytes); required in staging/production | unset (ephemeral in dev) |

Secrets never live in the environment or the repo (§4.9 item 16): every
secret is a `*_FILE` path pointing at a 0600 file, delivered on the VPS via
systemd `LoadCredential=`. Production deployment (systemd unit, nginx,
backups, staging isolation) lands with A7/A8; the SQLite database is created
and migrated automatically on first boot.

## Layout

```
src/            axum app (lib + thin main); modules stay ≤ ~300 lines
migrations/     sqlx migrations, applied at boot
tests/          in-process route tests (oneshot seam) + upstream-IdP mock
docs/           architecture + runbooks
deploy/         systemd/nginx/vps deployment artifacts (A7)
scripts/        smoke + conformance tooling (A8)
```
