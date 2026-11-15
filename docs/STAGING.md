# Staging instance + promotion gate (A8, §7.1 A8 / §8)

Staging is a **second systemd instance** on the same box (`autq-staging`,
A7) with its own SQLite database, its own signing keys, its own admin
token, and its **own Google OAuth client** — the D8 separation: staging and
production never share key material, the `oidc_keys` table, the database,
the admin token, or the Google client. The staging Google client's redirect
URIs list only staging origins; the prod client lists only prod origins.

## One-time provisioning (done 2026-11-14 via ahaqqu/vps)

1. **Google Cloud console**: create the *staging* OAuth client
   (`autq-staging`), authorized redirect URIs:
   - `https://autq-staging.ahaqqu.com/login/google/callback`
   - the smoke callback origin `http://127.0.0.1` (Google's loopback rule
     accepts any port; AutQ itself needs the exact literal — register it on
     the probe RP, see `scripts/smoke/README.md`)
2. **Everything on the box** is `sudo autq/bootstrap.sh staging pre-merge`
   (ahaqqu/vps repo): the `autq-staging` env file
   (`/etc/autq-staging/autq-staging.env`, root:root 0600 — systemd reads it,
   the process never does), the disjoint secrets under
   `/etc/autq-staging/secrets/` (keys/, audit-hmac.key, admin-token; the
   Google secret is pasted by hand), and the certbot cert-only lineage
   `-d autq-staging.ahaqqu.com` (webroot `/var/www/html`). The unit, vhost
   (port 8091 upstream) and deploy contract are installed by the vps
   applier from the repo's `autq-staging/` project.
3. **Probe RP client** for the smoke (sealed admin path — on the box:
   `sudo autq/bootstrap.sh staging register-app '<json>'`; locally via an
   SSH tunnel to loopback 8091): register `smoke-probe` with the literal
   redirect URIs per `scripts/smoke/README.md`.

## The promotion gate (§8 hard gate; runbook, not workflow)

No promotion without **all three** green:

| Gate | Command |
|---|---|
| 1. Repo suite (CI) | `cargo test` — includes the full in-process conformance subset (`tests/oidc_core.rs`: redirect match, state, nonce, code replay, PKCE plain, wrong-aud, expired code, iss echo, tamper rejection) |
| 2. Staging prober | `cargo run --bin autq-smoke -- --base-url https://autq-staging.ahaqqu.com --client-id smoke-probe --redirect-uri http://127.0.0.1:0/callback --expected-build "$(git rev-parse HEAD)"` (exit 0) — the build check binds the gate to the artifact (audit 2026-11-15 #6) — **automated**: runs on every main push in `.github/workflows/deploy-staging.yml` right after the staging deploy, and again as a promotion precondition in `promote-prod.yml` |
| 3. Staging full login flow | `SMOKE_FIXED_PORT=8989 node scripts/smoke/smoke.mjs --base-url https://autq-staging.ahaqqu.com` (exit 0; the port must be the probe RP's registered literal — exact match allows no wildcards). No credentials needed while the profile session (`~/.cache/autq-smoke-profile`) is live — the script types nothing and aborts cleanly if Google asks; re-warm once attended (`SMOKE_HEADED=1` + staging credentials) when that happens. Deliberately not in CI: it would store the staging Google password in CI secrets and type it headless from datacenter IPs into Google's bot detection |

Then, and only then:

```sh
vps-deploy autq            # promote the same tree to production
```

**Rollback path** (fast, §7.2): `vps-deploy autq --rollback` — the previous
tree is kept; keys/state live outside the swapped tree. **Verify rollback
once on staging** (swap to previous, run the prober, restore) and record in
`docs/DEPLOY.md`.

A failed gate = stop. Diagnose on staging; there is no "promote anyway".

## Environment separation proof (D8)

After any key operation, verify staging and production publish **different**
kids:

```sh
curl -s https://autq-staging.ahaqqu.com/.well-known/jwks.json | jq -r '.keys[].kid'
curl -s https://autq.ahaqqu.com/.well-known/jwks.json      | jq -r '.keys[].kid'
# disjoint sets, and each iss pinned by consumers
```

Staging tokens must fail production-issuer verification and vice versa
(the `iss` is distinct AND the keys are distinct — the second is the real
defence; §4.4 D8).
