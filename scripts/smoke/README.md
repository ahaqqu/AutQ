# Smoke test (A8) — full login flow against staging

Two layers, both green before any production promotion (§8 hard gate;
`docs/DEPLOY.md`):

1. **Protocol conformance prober** — `cargo run --bin autq-smoke -- \
   --base-url https://autq-staging.ahaqqu.com` (optionally `--client-id
   smoke-probe --redirect-uri …` after registering the probe RP once).
   No browser, no identity created; 14 checks: discovery shape, JWKS
   ETag/304, authorize bounce, exact redirect match, PKCE `plain`,
   `state`/`nonce` requirements.

2. **Full login flow** (this directory) — the complete journey:
   redirect → Google (staging client) → callback → token → JWKS verify.
   This script **is** the relying party: it spins a local callback
   listener, drives a headless browser, and verifies the ID token offline
   against the published JWKS (signature, iss/aud/nonce echo, TTL,
   tamper-rejection). The token endpoint response itself is asserted field
   by field (#52 — the 2026-11-14 run passed 17/17 against a response no
   standards-compliant RP could consume): `token.status_200`,
   `token.id_token_present` (non-empty string — REQUIRED for the code flow,
   OIDC Core §3.1.3.3), `token.access_token_present` (non-empty string),
   `token.token_type_bearer` (`Bearer`, case-insensitive),
   `token.expires_in_positive` (finite number > 0), `token.scope_string`
   (string). The layer's tally is path-dependent: 22 checks when the login
   page renders (`autq.login_page_rendered` + `autq.login_flow_progressed`),
   21 when a live SSO session fast-paths past it (`autq.sso_fast_path`).
   Those checks live in the dependency-free pure module
   `token-response.mjs`, proven browser-free by
   `token-response.test.mjs` — it imports only the module and Node
   builtins, so it runs without `node_modules`:

   ```sh
   node --test
   ```

   CI covers this dependency-free layer in the required `test` job: `npm ci`
   from the lockfile, `node --check` on `smoke.mjs`, `token-response.mjs`, and
   `token-response.test.mjs`, then `npm test` (`node --test`). The attended
   Google login flow above — Playwright browser binaries, the staging Google
   account, and the `SMOKE_HEADED=1` profile re-warm — remains manual and out
   of CI.

## One-time setup

```sh
cd scripts/smoke
npm install && npx playwright install chromium
```

Register the probe RP on staging (loopback via SSH tunnel to the sealed
admin path, port 8091 — or on the box: `sudo autq/bootstrap.sh staging
register-app '<json>'`):

```sh
ssh -L 8091:127.0.0.1:8091 <staging box>   # then, locally:
curl -s localhost:8091/internal/admin/clients \
  -H "Authorization: Bearer $(cat /path/to/staging-admin-token)" \
  -H "content-type: application/json" \
  -d '{"client_id":"smoke-probe","kind":"rp","redirect_uris":["http://127.0.0.1:8989/callback","http://127.0.0.1:0/callback"]}'
```

The callback URI must be a REGISTERED literal (§4.9 item 2: exact match —
no prefixes, no wildcards, so `http://127.0.0.1:*/callback` would never
match). Run the login flow with `SMOKE_FIXED_PORT=8989` so the listener
binds the registered port; the prober's `http://127.0.0.1:0/callback`
entry is literal — nothing ever connects to port 0, gate 2 only checks
that the authorize response targets the exact registered URI.

## Run (the promotion gate)

```sh
SMOKE_FIXED_PORT=8989 node smoke.mjs --base-url https://autq-staging.ahaqqu.com
cargo run --bin autq-smoke -- --base-url https://autq-staging.ahaqqu.com \
  --client-id smoke-probe --redirect-uri http://127.0.0.1:0/callback \
  --expected-build "$(git rev-parse HEAD)"
```

`SMOKE_GOOGLE_EMAIL` / `SMOKE_GOOGLE_PASSWORD` are **optional** (a dedicated
staging account only — never production creds, D8). The persistent profile
(`~/.cache/autq-smoke-profile`) keeps that account signed in, so the normal
run types nothing. If the profile session has died and Google asks for a
login, the run aborts cleanly with re-warm instructions instead of typing
anything; re-warm it once, attended:

```sh
SMOKE_HEADED=1 SMOKE_GOOGLE_EMAIL=staging-bot@ahaqqu.com SMOKE_GOOGLE_PASSWORD=… \
  SMOKE_FIXED_PORT=8989 node smoke.mjs --base-url https://autq-staging.ahaqqu.com
```

## Google-leg caveats

Headless Google sign-in can trip bot detection (2FA prompts, "unusual
activity" interstitials). Run `SMOKE_HEADED=1 node smoke.mjs …` for an
attended run when the headless path is challenged. The staging account
should have 2FA disabled (or use an app-password-style flow) and be
locked to the staging Google client.

## Hourly synthetic probe (§5 monitoring)

`probe.sh` runs the no-login checks (discovery + JWKS + authorize bounce)
against **production** — it detects an identity outage *between* deploys,
which the deploy-time gate cannot. On the box it is wired as
`autq-probe.timer` by the ahaqqu/vps repo (`autq/probe/autq-probe.sh`,
installed at `/usr/local/sbin/autq-probe`); keep the two copies in step.

The authorize-bounce fixture must be a REGISTERED (client, redirect) pair —
exact match allows no wildcards, and an unregistered client 400s before any
bounce. Register `smoke-probe` on PRODUCTION with the literal
`https://probe.invalid/cb` redirect (a nonexistent host on purpose: the
unauthenticated bounce never redirects there):

```sh
sudo autq/bootstrap.sh prod register-app '{"client_id":"smoke-probe","kind":"rp","redirect_uris":["https://probe.invalid/cb"]}'
```
