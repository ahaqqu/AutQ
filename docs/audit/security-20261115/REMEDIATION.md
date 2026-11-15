# Remediation ledger — security audit 2026-11-15 (run 1)

Human-owned status tracker for the seven confirmed findings in
[REPORT.md](REPORT.md) / [findings.json](findings.json). The run artifacts
(`findings.json`, `REPORT.md`, `FINDINGS-DETAIL.md`, `NEEDS-VALIDATION.md`,
`coverage-ledger.json`) are the audit's output and stay byte-frozen after the
run — remediation status lives here, keyed by the finding's fingerprint.

Updated: 2026-11-15.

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

## Needs-validation leads

The four leads in [NEEDS-VALIDATION.md](NEEDS-VALIDATION.md) stay **open
leads** — each is a single named, owner-observable fact away from a verdict.
AutQ PR #40 landed code-side hardening for the code-adjacent parts (strict
posture parsing, aborting time anchors, draft hygiene); the deployment-side
facts remain unchecked and are not claimed resolved here.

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
