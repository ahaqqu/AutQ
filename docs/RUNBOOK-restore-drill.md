# Runbook: restore drill (§5 hard gate: "restore drill executed once" before MVP)

Authority: §5 ("restore drill is an acceptance criterion"), DokumenQ §5.6
rule, §4.12 (RTO ≤ 1 h, RPO ≤ 24 h). **Executed 2026-11-14** — log in
`docs/DEPLOY.md`; this is the repeatable procedure.

## Scope

Restored: `users`, `clients`, `app_grants`, `oidc_keys` (public halves),
`audit_log` — the identity state snapshot taken nightly by
`autq-backup.service` (the vps-installed `/usr/local/sbin/autq-backup`,
ahaqqu/vps `autq/backup/autq-backup.sh`; one snapshot carries BOTH
instances' databases). NOT restored: signing keys (rotation is the
recovery path — D19; `docs/RUNBOOK-key-rotation.md`), the Google client
(operator-held), env files (vps applier is the source of truth).

## Drill steps (execute on staging; record date + result in DEPLOY.md)

1. **Stop staging** and **restore** the latest snapshot (the restic env
   lives in the root-only `/etc/autq/backup.env` — source it, never inline
   it on a command line):

   ```sh
   systemctl stop autq-staging
   set -a; . /etc/autq/backup.env; set +a
   restic restore latest --target /tmp/autq-restore
   ```

2. **Swap state**: the snapshot holds the backup scratch dir with both
   databases — install the staging one (stale `-wal`/`-shm` must go first,
   or the swapped main file corrupts):

   ```sh
   DB=$(find /tmp/autq-restore -name 'autq-staging.db' | head -1)
   rm -f /var/lib/autq-staging/autq.db-wal /var/lib/autq-staging/autq.db-shm
   install -o autq -g autq -m 0600 "$DB" /var/lib/autq-staging/autq.db
   ```

3. **Fresh signing key** (simulating "keys are gone" — D19 means the
   restore genuinely has no keys). Move the old key file out of the `*.pem`
   scan so the boot sync stamps its `kid` `retired_at`:

   ```sh
   /srv/autq-staging.app/autq keygen --out /etc/autq-staging/secrets/keys/drill.pem --bits 2048
   mv /etc/autq-staging/secrets/keys/signing-current.pem \
      /etc/autq-staging/secrets/keys/signing-current.pre-drill
   systemctl start autq-staging
   ```

4. **Verify** (the drill's actual assertions):
   - `systemctl status autq-staging` healthy; `/healthz` returns `db: true`;
   - login works end-to-end via the staging Google client (the full
     Playwright smoke; note the smoke's SSO fast path — a warm browser
     profile short-circuits the login page, `scripts/smoke/smoke.mjs`);
   - `oidc_keys` shows the drill key as the only non-retired row, and it is
     the only `kid` in the published JWKS (old `kid`s had no files and got
     stamped `retired_at` — expected and audited);
   - `clients`/`app_grants` rows match the backup you restored;
   - `audit_log` history intact (append-only discipline survived).
5. **Time it**: RTO = stop → verified login. Target ≤ 1 h. RPO = age of the
   used snapshot ≤ 24 h (nightly cadence; the `restic restore` summary
   prints the snapshot's own timestamp).
6. **Record** the drill date, snapshot age, RTO, and any deviations in
   `docs/DEPLOY.md` § drill log. A drill that has never run is not a
   backup story — it is a hope.

## After a real restore (production)

1. Rotate keys (compromise unknown ⇒ treat as compromised:
   `RUNBOOK-key-rotation.md` § emergency).
2. Reconcile RPO loss: logins between snapshot and loss must re-authenticate
   (RP local sessions survive; only new logins are affected — §4.5).
3. Post-mortem entry in `audit_log` (`actor=system`, `action=service.restore`).
