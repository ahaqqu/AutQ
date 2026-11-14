# Runbook: account deletion cascade (A10, §4.9 item 8 / §4.6 / §9.11)

Authority: §4.9 item 8 ("one AutQ admin/API op deletes the canonical
identity + sessions + grants; apps receive a documented deletion-contract
hook — v1: manual runbook per app"), D12/D16 (honesty: a runbook is a
process, not a mechanism), §9.11 (tombstone + new `sub` on return).

## What the AutQ purge does (the mechanism)

`POST /internal/admin/subjects/purge` (sealed admin path — loopback +
bearer, A4 discipline), two-key confirmation:

```json
{ "google_subject": "<google subject>", "confirm_sub": "<the canonical sub>" }
```

Inside **one transaction** (no partial purges, §4.9 item 1):

1. `users` row deleted (canonical identity);
2. `session_owners` bindings deleted — the browser's SSO session stops
   resolving (the tower-sessions row itself dies with the sweeper; the
   session id is dead because `home`/`authorize` treat an unresolvable
   identity as logged out and destroy the cookie);
3. all `auth_codes` for the subject deleted — a live code can never mint a
   token for the retired `sub`;
4. all `app_grants` for the subject deleted;
5. a **tombstone** row recorded (`deleted_subjects`, hash of the Google
   subject + retired sub, 90-day retention) — §9.11(a): a returning Google
   account is issued a **NEW** `sub`, never the old one. Reuse would
   silently resurrect app projections and the domain data hanging off them.

Audited as `admin.purge` with the subject **tag** (truncated HMAC) and the
counts — no raw identifiers in the audit trail (§4.9 item 5).

**The purge op never sends anything to the apps.** That is the v1 contract,
stated plainly (D16).

## Per-app deletion contract (runbook v1 — the process)

When the operator purges a subject, they must run the per-app steps below
*in the same maintenance window*. Until a push/back-channel exists
(out of scope, §4.9 item 8), this is a **tracked obligation with a runbook
owner** — not a closed loop.

| App | Deletion action at purge time | Notes |
|---|---|---|
| **RumaQ** | Delete/annotate rows keyed by `users.autq_sub == <retired sub>`; keep `google_id`-linked rows only if a separate legal basis applies | R1's additive column is the join key; the projection purge is a manual SQL step recorded in RumaQ's ops docs until R5's propagation decision |
| **BayiQ** | Same shape: purge projections keyed by the AutQ `sub` | Greenfield; contract lands with its relying-party integration (B1) |
| **KajianQ-admin** | n/a in v1 (admin SSO is P3) | |
| **m2m service clients** | Not subjects — revoke the *client* (A4) instead | Service tokens die ≤ 15 min (A6) |

The retired `sub` is the correlation key for every app: it is in the purge
response and the operator's record. Apps purge projections **keyed by the
retired `sub`** — never by email (D11: email is not an identifier).

### Honest limits (D16 — state them during any incident)

- The purge removes the canonical identity and AutQ-side data. **It is not
  GDPR erasure while app projections remain** until the per-app steps run.
- Apps' *local sessions* (e.g. RumaQ's `rumaq_session`) survive until their
  own expiry/revocation machinery (`session_epoch`) acts — AutQ logout
  semantics are per-app (§9.10); deletion is stronger than logout only at
  the AutQ layer.
- `audit_log` rows are append-only and retained ≥ 1 year; they contain only
  the subject *tag*, which is retained deliberately (§4.12).

## Retention sweep

Expired tombstones (> 90 days) are dropped by the hourly in-process
sweeper (`spawn_db_sweeper` in `src/routes/mod.rs`; the op is
`autq::store::deletions::sweep_expired_tombstones`). There is no
standalone timer: tombstones age out only while the service runs — after
a restore, start the service and let a sweep tick elapse. After the
sweep, the Google subject is fully forgotten by AutQ — a return would be
an entirely new identity, which is the intended §9.11 behavior.

## Emergency variant: kill switch first, purge later

If the operator needs access revoked **now** but the full purge later
(e.g. open questions about data retention):

1. `POST /internal/admin/grants` with `status: "denied"` for
   `(subject, client_id)` — instant block at `/authorize` (A4);
2. revoke the user's sessions via the purge op when the window opens (the
   full purge also covers the grants row).

## Drill

Add to the A8/A7 drill cycle, once on staging:

1. Register + login a staging identity; note its `sub`.
2. Purge via the two-key op; verify every assertion in
   `tests/deletion_cascade.rs::purge_deletes_everything_and_tombstones`
   against the staging DB.
3. Re-login with the staging Google account; verify the **new** `sub` and
   that the old one appears nowhere (`users`, `auth_codes`, JWKS-issued
   tokens minted after the purge).
4. Record in `docs/DEPLOY.md` drill log.
