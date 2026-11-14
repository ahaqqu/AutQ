# Runbook: signing-key rotation (RS256 `kid` overlap) — §4.4

Authority: `docs/ENTERPRISE_ARCHITECTURE.md` §4.4 ("Rotation runbook
(operational, not automated)"). This generalizes the `HAQITA_INGEST_SECRET` /
`_NEXT` two-step discipline to JWKS keys, measured in minutes instead of
deploy cycles.

## Normal rotation (planned)

New-key-first, old-key-later. All steps are reversible until step 4.

1. **Generate** (on the box, as root):

   ```sh
   autq keygen --out /etc/autq/secrets/signing-$(date +%F).pem --bits 2048
   # → prints the new kid (RFC 7638 thumbprint); note it down
   ```

2. **Restart AutQ** (`systemctl restart autq`):

   - boot sync registers the new `kid` in `oidc_keys` (audit: `key.added`);
   - `/authorize` now **signs new tokens with the new `kid`** (newest key);
   - `/.well-known/jwks.json` serves **both** kids (overlap window).

3. **Wait out the overlap**: ≥ max(ID-token TTL, m2m access-token TTL) +
   JWKS cache TTL + margin → **≥ 35 minutes** (15 min m2m access-token
   TTL — the larger of the two, `M2M_TOKEN_TTL_CAP_SECS` — + 15 min RP
   cache + margin). Relying parties revalidate by `ETag`, so caches
   refresh at most one revalidation after their `max-age`.

4. **Retire** the old key:

   ```sh
   mv /etc/autq/secrets/signing-<old-date>.pem /etc/autq/secrets/retired/
   systemctl restart autq
   ```

   Boot sync stamps `retired_at` on the old `kid` (audit: `key.retired`);
   the JWKS no longer lists it. Verify:

   ```sh
   curl -s https://autq.ahaqqu.com/.well-known/jwks.json | jq '.keys[].kid'
   ```

5. **Verify** a fresh login end-to-end (staging smoke, A8) and confirm
   `oidc_keys` rows (`sqlite3 /var/lib/autq/autq.db 'SELECT kid,
   not_before, retired_at FROM oidc_keys;'`).

## Emergency rotation (suspected key compromise)

1. Generate a new key (step 1 above).
2. Restart AutQ — new tokens signed with the new `kid` immediately.
3. **Remove the compromised key file and restart again immediately** — do
   NOT wait out an overlap: the old key must stop verifying tokens now.
   Any RP still holding the old cached JWKS for ≤ 15 min will reject new
   tokens signed by the new `kid` only if they did not revalidate; RumaQ
   revalidates on unknown `kid`, so the practical outage is minutes.
4. Audit: check `audit_log` for unexpected `token.issue` during the window
   between suspected compromise and retirement; notify consumers to treat
   tokens signed by the old `kid` after the compromise timestamp as void.
5. Never back up the compromised key. Keys are restored by rotation, not
   from backups (§5, D19).

## Staging/production separation (D8)

Staging and production never share key files, the `oidc_keys` table, the
SQLite database, or the Google client. The issuer differs, but that is a
defence only because every RP pins `iss` exactly (§4.4).

## Restore drill linkage

A lost key is a forced rotation (cheap). The data-restore drill (A7,
`RUNBOOK-restore-drill.md`) restores `users`/`clients`/`grants` state —
**not** signing keys (§5: keys are recovered by rotation, never from
backups; a backed-up stolen key is a fleet-wide compromise).
