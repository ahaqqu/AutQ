# Deploy & operations runbook (A7, §5/§7.2)

AutQ runs on the VPS as a **systemd service behind nginx** at
`autq.ahaqqu.com` (DokumenQ pattern): one binary, SQLite state on disk,
secrets as root-owned 0600 files via the vps applier. Scale up, never out
(§4.13).

## Layout on the box

| Path | Purpose |
|---|---|
| `/srv/autq/bin/autq` | the binary (swapped by deploys; read-only to the unit) |
| `/srv/releases/autq/{current,previous}` | release trees kept by `vps-deploy` for rollback |
| `/var/lib/autq/autq.db` | SQLite (WAL) — identity state, lives outside deploys |
| `/etc/autq/autq.env` | env file (0600) — non-secret knobs (`deploy/env/autq.env.example`) |
| `/etc/autq/secrets/` | 0600 root-owned secrets; unit reads them via `LoadCredential=` |
| `/var/lib/autq-staging`, `/etc/autq/secrets-staging/` | staging instance (D8: nothing shared with prod) |

## First provisioning (V1 in ahaqqu/vps)

1. `useradd -r -d /var/lib/autq -s /usr/sbin/nologin autq`
2. Copy `deploy/systemd/autq.service` → `/etc/systemd/system/`; adapt the
   applier manifest (`deploy/deploy.conf`) to the vps applier grammar.
3. Secrets (root-only, 0600, `chown root:autq` so `LoadCredential` can read):
   - `secrets/keys/signing-current.pem` ← `autq keygen --out …` (runbook A5)
   - `secrets/audit-hmac.key` ← 32 random bytes (hex or raw)
   - `secrets/admin-token` ← 256-bit token (for the sealed admin surface)
   - `secrets/google-client-secret` ← the fleet's one Google client secret
4. nginx: `deploy/nginx/autq.conf`; certbot **cert-only** lineage:
   `certbot certonly --webroot -w /var/www/certbot -d autq.ahaqqu.com`
5. DNS: `autq.ahaqqu.com` A → box, **DNS-only grey cloud** (§9.4 v1).
6. Backups: `deploy/backup/autq-backup.sh` + restic repo + **offline copy of
   the restic password**; keys are NOT in backups (D19).
7. Register the first clients via the sealed admin path (A4) — loopback
   only; nginx returns 404 for `/internal/` from outside.

## Deploy (§7.2)

```sh
cargo build --release           # locally or in CI; ship target/release/autq
vps-deploy autq                 # applier: swap tree → restart unit (contract)
```

Promotion rule (A8): **staging smoke green first** — all three gates of
`docs/STAGING.md` (repo suite incl. the in-process conformance subset, the
live `autq-smoke` prober, the full Playwright login flow). A red gate
blocks promotion (§8 hard gate); there is no "promote anyway".

## Rollback (§7.2 — every step reversible)

```sh
vps-deploy autq --rollback      # previous release tree → swap → restart
```

Keys/state live outside the swapped tree, so a bad binary never loses
identity state. The old login path/clients remain registered through any
soak window; an AutQ outage post-cutover degrades to "no new logins" while
relying parties' local sessions keep working (§4.5).

## Monitoring (§5, Rev 2 addition)

- certbot expiry check (≥ 14 days warning) — vps doctor entry;
- disk free-space alert (disk is the box's constraint, D18);
- `/healthz` probes the DB (A1) — wired into the vps doctor;
- **synthetic login probe** (A8): hourly `/authorize` bounce against
  production from staging — detects an identity outage *between* deploys,
  which a deploy-time smoke cannot.

## Drill log (restore drill — §5 hard gate)

| Date | Snapshot age | RTO | Result |
|---|---|---|---|
| (pending — run once on staging per docs/RUNBOOK-restore-drill.md) | | | |

## Hard gates before production promotion (§8)

- [ ] A8 smoke green + OIDC conformance subset green
- [ ] restore drill executed once (log above)
- [ ] rollback verified once (`vps-deploy autq --rollback` on staging)
- [ ] no secret values in any repo
- [ ] staging and production signing keys provably distinct (D8)
