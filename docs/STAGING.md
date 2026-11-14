# Staging instance + promotion gate (A8, §7.1 A8 / §8)

Staging is a **second systemd instance** on the same box (`autq-staging`,
A7) with its own D1→SQLite database, its own signing keys, its own admin
token, and its **own Google OAuth client** — the D8 separation: staging and
production never share key material, the `oidc_keys` table, the database,
the admin token, or the Google client. The staging Google client's redirect
URIs list only staging origins; the prod client lists only prod origins.

## One-time provisioning

1. **Google Cloud console**: create the *staging* OAuth client
   (`autq-staging`), authorized redirect URIs:
   - `https://autq-staging.ahaqqu.com/login/google/callback`
   - the smoke callback origin(s) (`http://127.0.0.1:*/callback` for the
     Playwright smoke's local RP listener)
2. **Secrets** (root-only 0600, distinct from production):
   ```sh
   autq keygen --out /etc/autq/secrets-staging/keys/signing.pem --bits 2048
   dd if=/dev/urandom bs=32 count=1 | base64 > /etc/autq/secrets-staging/audit-hmac.key
   dd if=/dev/urandom bs=32 count=1 | base64 > /etc/autq/secrets-staging/admin-token
   # google-client-secret ← the STAGING client secret
   chmod -R go-rwx /etc/autq/secrets-staging && chown -R root:autq /etc/autq/secrets-staging
   ```
3. **Env**: `deploy/env/autq-staging.env.example` → `/etc/autq/autq-staging.env`.
4. **Unit**: `deploy/systemd/autq-staging.service` → enable + start.
5. **nginx**: staging vhost (copy of `autq.conf` with the staging host and
   port 8081 upstream; cert-only lineage
   `-d autq-staging.ahaqqu.com`).
6. **Probe RP client** for the smoke (loopback via SSH tunnel — A4 sealing):
   register `smoke-probe` per `scripts/smoke/README.md`.

## The promotion gate (§8 hard gate; runbook, not workflow)

No promotion without **all three** green:

| Gate | Command |
|---|---|
| 1. Repo suite (CI) | `cargo test` — includes the full in-process conformance subset (`tests/oidc_core.rs`: redirect match, state, nonce, code replay, PKCE plain, wrong-aud, expired code, iss echo, tamper rejection) |
| 2. Staging prober | `cargo run --bin autq-smoke -- --base-url https://autq-staging.ahaqqu.com --client-id smoke-probe --redirect-uri http://127.0.0.1:0/callback` (exit 0) |
| 3. Staging full login flow | `SMOKE_FIXED_PORT=8989 node scripts/smoke/smoke.mjs --base-url https://autq-staging.ahaqqu.com` with staging Google credentials (exit 0; the port must be the probe RP's registered literal — exact match allows no wildcards) |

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
