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
| `/var/lib/autq-ops` | job status records (root:root 755, records 0644) — `backup.status` is what the vps doctor reads |
| `/usr/local/sbin/autq-backup`, `/usr/local/sbin/autq-probe` | the vps-installed backup body and hourly probe (ahaqqu/vps `autq/backup/`, `autq/probe/`) |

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
4. Backups: **done 2026-11-14** (ahaqqu/vps PR #45) — nightly encrypted
   restic of BOTH instances' SQLite to the owner's R2 bucket
   (`autq-backup.timer`, 03:40; retention 7 daily / 5 weekly / 12 monthly,
   §4.12). Keys are NOT in backups (D19 — a lost key is a forced rotation);
   the restic password has an offline copy in the owner's password manager.
   The §5 restore drill was executed the same day (log below).
5. Register relying parties via the sealed admin path (A4) — loopback
   only; nginx returns 404 for `/internal/` from outside.

## Deploy (§7.2)

**Automated path (default)**: `.github/workflows/deploy-staging.yml` fires on
every main push — builds in `rust:1-bookworm`, uploads via the
`autq-staging-deploy` identity, runs the deploy contract, then Gate 2.
Production promotion is `.github/workflows/promote-prod.yml`, run by hand
(`gh workflow run promote-prod` or the Actions button): it re-runs the
staging prober for the exact commit as its own precondition, deploys via the
`autq-deploy` identity, then probes production. The deploy identities are
GitHub Actions secrets (`AUTQ_DEPLOY_KEY`, `AUTQ_STAGING_DEPLOY_KEY`,
`SSH_KNOWN_HOSTS`); the box-side contract still rejects any artifact
uploaded by the wrong identity, and stale same-named artifacts are cleared
before upload (rsync skips identical size/mtime files, which would
otherwise leave the previous identity's file in place).

Manual fallback (attended runbook — same contract, no secrets in CI):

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
- **synthetic probe** (A8): hourly, no-login — discovery issuer + RS256,
  JWKS kid, authorize bounce against **production**. Wired 2026-11-14 as
  `autq-probe.timer` (vps PR #45, `/usr/local/sbin/autq-probe`); the
  `smoke-probe` RP is registered on production with the literal
  `https://probe.invalid/cb` redirect (a nonexistent host — the bounce
  never redirects there). Detects an identity outage *between* deploys,
  which a deploy-time smoke cannot. Alerting = failed unit + journal
  (the doctor flags failed units); a dedicated alert destination is still
  an open follow-up;
- **backup record** (§5): `/var/lib/autq-ops/backup.status` — written
  atomically every run (pending → ok/failed); the vps doctor reads it and
  names ok-≤48h / pending / failed / never-run explicitly, so a stopped
  nightly cadence or an unconfigured backup looks failed, not silent.

## Drill log (restore drill — §5 hard gate)

| Date | Snapshot age | RTO | Result |
|---|---|---|---|
| 2026-11-14 | ~1 min (snapshot 13:04:56 CET from the first R2 backup; restored 13:05:55 CET) | 8 s stop→healthz `db:true`; full verified login (Gate 3, 17/17) minutes after | PASS — restored into a clean staging state, fresh `autq keygen` (D19: keys were never in the backup), old kid stamped `retired_at`, drill kid the only active + published JWKS key, `smoke-probe` client and `audit_log` intact |

## Hard gates before production promotion (§8)

- [x] A8 smoke green + OIDC conformance subset green — 2026-11-14: prober
      14/14 + full Playwright login 17/17 against staging (`smoke-probe` RP)
- [x] restore drill executed once — 2026-11-14: restic restore from the
      real R2 repo → staging healthz `db:true` in 8 s, fresh keygen
      (D19), old kid retired, full login 17/17 (log above)
- [x] rollback verified once (`vps-deploy autq-staging --rollback` →
      prober 14/14 on the previous tree → redeploy → 14/14) — 2026-11-14
- [x] no secret values in any repo (bin/check-secrets + manual secret paste)
- [x] staging and production signing keys provably distinct (D8) —
      2026-11-14: published JWKS kids are disjoint sets
