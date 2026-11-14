# Deploy & operations runbook (A7, §5/§7.2)

AutQ runs on the VPS as **two systemd services behind nginx** — production
at `autq.ahaqqu.com` (loopback 8090) and staging at
`autq-staging.ahaqqu.com` (loopback 8091) — one binary each, SQLite state
on disk, secrets as root-owned 0600 files delivered via `LoadCredential=`.
The **installed host truth is the ahaqqu/vps repo** (`autq/` +
`autq-staging/` projects: unit, vhost, deploy contract, sudoers,
bootstrap); the copies in this repo's `deploy/` are the original drafts.
Scale up, never out (§4.13).

## Layout on the box

| Path | Purpose |
|---|---|
| `/srv/autq.app/autq` | the production binary (root-owned; swapped by `vps-deploy`) |
| `/srv/autq.app.previous`, `.failed` | rollback trees kept by the deploy contract |
| `/srv/autq-staging.app/autq` | the staging binary (same contract, `vps-deploy autq-staging`) |
| `/var/lib/autq/autq.db`, `/var/lib/autq-staging/autq.db` | SQLite (WAL) per instance — lives outside deploys |
| `/etc/autq/autq.env`, `/etc/autq-staging/autq-staging.env` | env files (root:root 0600, read by systemd `EnvironmentFile=` — the unprivileged process never opens them) |
| `/etc/autq/secrets/`, `/etc/autq-staging/secrets/` | root-owned secret sources via `LoadCredential=` (keys/, audit-hmac.key, admin-token, google-client-secret) |

The deploy contract is `/etc/vps/deploy/autq(-staging).conf`; uploads land
at `/srv/vps-incoming/<app>.tar.gz` as the `autq-deploy` /
`autq-staging-deploy` identities.

## First provisioning (done 2026-11-14; ahaqqu/vps PR #41)

1. Cloudflare DNS: A `autq` + A `autq-staging` → box, **DNS-only grey
   cloud** (§9.4 v1).
2. `sudo autq/bootstrap.sh prod|staging pre-merge` (vps repo): service user,
   state roots, RSA-2048 signing key (`secrets/keys/signing-current.pem`),
   audit HMAC key, admin token, env files, certbot **cert-only** webroot
   (`-w /var/www/html`) lineages. The Google client secret is pasted by the
   owner into `secrets/google-client-secret` by hand.
3. Merge the vps PR → the applier installs unit + vhost + deploy contract +
   sudoers; `bin/bootstrap` creates the deploy identities.
4. Backups: **fast-follow PR** (§5 hard gate before BayiQ integration) —
   restic repo + offline password; keys are NOT in backups (D19).
5. Register relying parties via the sealed admin path (A4) — loopback
   only; nginx returns 404 for `/internal/` from outside.

## Deploy (§7.2)

```sh
docker run --rm -v "$PWD":/src -w /src rust:1-bookworm cargo build --release
tar -czf autq.tar.gz -C target/release autq
rsync -a autq.tar.gz autq-deploy:/srv/vps-incoming/
ssh autq-deploy 'sudo -n /usr/local/sbin/vps-deploy autq'
```

The build runs in `rust:1-bookworm` (Debian glibc match with the box;
never build on the box — no swap). Staging is the same contract with the
`autq-staging-deploy` identity and `vps-deploy autq-staging`.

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

- [x] A8 smoke green + OIDC conformance subset green — 2026-11-14: prober
      14/14 + full Playwright login 17/17 against staging (`smoke-probe` RP)
- [ ] restore drill executed once (log above — fast-follow backup PR)
- [x] rollback verified once (`vps-deploy autq-staging --rollback` →
      prober 14/14 on the previous tree → redeploy → 14/14) — 2026-11-14
- [x] no secret values in any repo (bin/check-secrets + manual secret paste)
- [x] staging and production signing keys provably distinct (D8) —
      2026-11-14: published JWKS kids are disjoint sets
