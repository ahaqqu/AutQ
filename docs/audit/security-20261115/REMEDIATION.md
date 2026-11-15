# Remediation ledger — security audit 2026-11-15 (run 1)

Human-owned status tracker for the seven confirmed findings in
[REPORT.md](REPORT.md) / [findings.json](findings.json). The run artifacts
(`findings.json`, `REPORT.md`, `FINDINGS-DETAIL.md`, `NEEDS-VALIDATION.md`,
`coverage-ledger.json`) are the audit's output and stay byte-frozen after the
run — remediation status lives here, keyed by the finding's fingerprint.

Updated: 2026-11-15 (NV leads validated same day — see below).

## Confirmed findings

| # | Fingerprint | Severity | Status | Resolved by | Evidence at close |
|---|-------------|----------|--------|-------------|-------------------|
| 1 | `ratelimit.rs:Scope:classify:HEAD-serves-GET-routes` | medium | remediated | AutQ PR #36 | merged 2026-11-15 05:26; deployed in build `2a9a076` |
| 2 | `ratelimit.rs:Scope:classify:callback-route-unclassified` | medium | remediated | AutQ PR #36 | merged 2026-11-15 05:26; deployed in build `2a9a076` |
| 3 | `systemd:staging-and-prod-units-share-user-autq` | medium | remediated (verified live) | vps PR ahaqqu/vps#46 (merged `7ffadfa`) + on-box migration 2026-11-15 | installed unit runs `User=autq-staging` with `InaccessiblePaths=-/var/lib/autq` + `ProtectProc=invisible`; prod unit symmetric; state roots owned by distinct uids (`autq:autq` / `autq-staging:autq-staging`, interior files included); `ops/doctor.sh` isolation checks green; JWKS kid unchanged through the migration restart (`UL9Mi4x4L7nn…`); next applier pass a settled no-op |
| 4 | `ratelimit.rs:Limiters:keyed-state-never-pruned` | medium | remediated | AutQ PR #41 | merged 2026-11-15 05:30; deployed in build `2a9a076` |
| 5 | `routes/admin_guard.rs:guard-after-extractor` | low | remediated | AutQ PR #38 | merged 2026-11-15 05:33; deployed in build `2a9a076` |
| 6 | `promote-prod.yml:gate2-precondition-not-bound-to-promoted-artifact` | low | remediated | AutQ PR #39 | merged 2026-11-15 05:36; `AUTQ_BUILD_COMMIT` stamp + `/healthz` binding + `--expected-build` fail-closed prober live (healthz `build` == merged SHA observed on both hosts) |
| 7 | `autq-smoke.rs:silent-check-skip-on-transport-error` | low | remediated | AutQ PR #39 | merged 2026-11-15 05:36; prober fails on transport-skipped checks (fail-closed `--expected-build` path) |

Deployed binary at close: build `2a9a076` (= AutQ commit `2a9a076`, which
postdates every AutQ remediation PR above), served by both
`https://autq.ahaqqu.com/healthz` and `https://autq-staging.ahaqqu.com/healthz`.

## Needs-validation leads — validated 2026-11-15

All four leads in [NEEDS-VALIDATION.md](NEEDS-VALIDATION.md) are now settled:
each named owner-observable fact was observed on the box / in GitHub settings
on 2026-11-15, and the structural halves the leads identified were closed.
The lead file itself stays byte-frozen (run artifact); the dispositions live
here.

### NV-1 · dev-posture-default-and-cookie-secure-parse — **validated: no live downgrade**

- Live env files (root-read on the box): production `AUTQ_ENV=production`,
  staging `AUTQ_ENV=staging` — exactly the hardened posture, no drift edits.
  `AUTQ_SESSION_COOKIE_SECURE` is absent from both files, so the effective
  flag rides the hardened default, not a parse of a hand-set value.
- Live cookies (one unauthenticated GET per host): `Set-Cookie:
  __Host-autq_session=…; HttpOnly; SameSite=Lax; Secure; Path=/;
  Max-Age=604800` on **both** hosts — `__Host-` binding present and
  RFC 6265bis-valid, transport binding on. The feared `__Host-`-without-
  `Secure` sign-in outage does not exist.
- Code half closed by PR #40 (strict flag parse rejects unrecognized values;
  `AUTQ_ALLOW_INSECURE_SESSION_COOKIE` explicit escape required for
  `secure=false` in staging/production), deployed in build `2a9a076`.
- Installed vhosts are byte-equal to repo truth by construction: the applier
  installed them from vps main `7ffadfa` (transaction
  `20261115T090937177771928Z-7ffadfae012a-443634`).

### NV-2 · workflow-dispatch-is-sole-prod-approval — **validated: facts enumerated, compensating control added, second-person review unavailable**

- Write-capable actor set: exactly **`ahaqqu`** (push + admin) — the feared
  "any write-capable account" is a set of one (the owner).
- Branch protection/rulesets on `main`: **unavailable on this plan** (GitHub
  API 403: "Upgrade to GitHub Pro or make this repository public") — the
  workflow header's plan claim is accurate, and the absence matches the
  vps repo's documented accepted risk ("that absence is an accepted risk,
  not permission").
- The `production` environment exists but is inert: zero protection rules, no
  branch policy, referenced by no workflow. Required reviewers are the same
  plan-gated feature, so the environment cannot carry a second-person gate.
- Compensating control (this PR): `if: github.ref == 'refs/heads/main'` on
  `deploy-prod` — a dispatch on any other ref may build and pass Gate 2 but
  can no longer deploy to production.
- Residual: promotion remains single-person. Documented accepted risk; the
  binding-gate chain (build stamp → `/healthz` → `--expected-build`) means a
  promoted artifact is still provably the staging-validated build.

### NV-3 · third-party-actions-pinned-by-mutable-tag — **validated + remediated**

- All 12 `uses:` refs across the three workflows are pinned to full 40-hex
  commit SHAs (captured 2026-11-15; the tag carried in a trailing comment —
  `checkout@11d5960…`, `upload-artifact@ea165f8…`, `download-artifact@d3f86a1…`,
  `rust-cache@d1527c8…`, `rust-toolchain@3900882…`).
- Repo Actions policy flipped from `sha_pinning_required: false` to **`true`**
  (`allowed_actions` stays `all`): GitHub now server-side-refuses any
  unpinned third-party action in this repository.
- CI gains the `action-pinning` job: fails any future `uses:` ref that is not
  a full commit SHA (faster feedback than the server-side refusal, and it
  pins the policy in-repo where it is reviewable).

### NV-4 · epoch-zero-fail-open-fallback — **validated + remediated (both halves)**

- Live host fact (root on the box): `timedatectl` — NTP service **active**,
  system clock **synchronized**, RTC in UTC. No pre-epoch window exists today.
- Code half closed by PR #40: the three anchors **abort** on a pre-epoch
  clock (`util/time.rs` `expect`s, documented against this lead) — a stale-RTC
  boot now fails the service instead of failing open, converting the
  lead's lapsed-code consumability demo into a visible outage.
- Structural half closed by vps PR ahaqqu/vps#47: `After=time-sync.target` +
  `Wants=time-sync.target` on both AutQ units — the boot window the trace
  identified ("no time-sync ordering anywhere in either repo") no longer
  exists. The rehearse-on-staging option is moot: with aborting anchors plus
  target ordering there is no in-window behavior left to observe.


## Notes

- The fix for finding 3 lands in the [ahaqqu/vps](https://github.com/ahaqqu/vps)
  repository (installed host truth): dedicated `autq-staging` system user,
  manifest ownership row, unit `User=` flip, bootstrap migration sequencing
  (user-before-merge, recursive state convergence at verify, declared-vs-running
  uid restart), and the finding's regression clause owned twice —
  `tests/deploy-apps.test.sh` §23 (mutation-tested) and `ops/doctor.sh`.
- The `deploy/` unit drafts in this repository predate the split and are
  superseded drafts (design authority: `docs/ENTERPRISE_ARCHITECTURE.md` §5);
  the installed truth is the vps repo's `autq/` + `autq-staging/` projects.
