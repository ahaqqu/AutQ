# Runbook: restore drill (§5 hard gate: "restore drill executed once" before MVP)

Authority: §5 ("restore drill is an acceptance criterion"), DokumenQ §5.6
rule, §4.12 (RTO ≤ 1 h, RPO ≤ 24 h).

## Scope

Restored: `users`, `clients`, `app_grants`, `oidc_keys` (public halves),
`audit_log` — the identity state snapshot from `deploy/backup/autq-backup.sh`.
NOT restored: signing keys (rotation is the recovery path — D19;
`docs/RUNBOOK-key-rotation.md`), the Google client (operator-held), env
files (vps applier is the source of truth).

## Drill steps (execute once on staging; record date + result in DEPLOY.md)

1. **Stop staging**: `systemctl stop autq-staging`.
2. **Restore** the latest restic snapshot to a scratch dir:

   ```sh
   restic restore latest --target /tmp/autq-restore
   ```

3. **Swap state**: move `/tmp/autq-restore/autq.db.snapshot` to
   `/var/lib/autq-staging/autq.db` (chown autq:autq, 0600).
4. **Fresh signing key** (simulating "keys are gone"):

   ```sh
   autq keygen --out /etc/autq/secrets-staging/keys/drill.pem --bits 2048
   systemctl start autq-staging
   ```

   The boot sync registers the new `kid`; old `kid`s in the restored
   `oidc_keys` table have no files and get stamped `retired_at` (expected
   and audited).
5. **Verify** (the drill's actual assertions):
   - `systemctl status autq-staging` healthy; `/healthz` returns `db: true`;
   - login works end-to-end via the staging Google client;
   - `oidc_keys` shows the drill key as the only non-retired row;
   - `clients`/`app_grants` rows match the backup you restored;
   - `audit_log` history intact (append-only discipline survived).
6. **Time it**: RTO = stop → verified login. Target ≤ 1 h. RPO = age of the
   used snapshot ≤ 24 h (nightly cadence).
7. **Record** the drill date, snapshot age, RTO, and any deviations in
   `docs/DEPLOY.md` § drill log. A drill that has never run is not a
   backup story — it is a hope.

## After a real restore (production)

1. Rotate keys (compromise unknown ⇒ treat as compromised:
   `RUNBOOK-key-rotation.md` § emergency).
2. Reconcile RPO loss: logins between snapshot and loss must re-authenticate
   (RP local sessions survive; only new logins are affected — §4.5).
3. Post-mortem entry in `audit_log` (`actor=system`, `action=service.restore`).
