# AutQ Security Audit — Run 1 Report

**Repo:** AutQ (`/home/ahaqqu/Projects/AutQ`) · **Source ref:** `b4b03a2` (main HEAD after `git pull --ff-only`; worktree dirty only with untracked `.zcode/`, `target-docker/` — excluded from scope) · **Date:** 2026-11-15 · **Profile:** `standard` (full six-phase workflow) · **Budget:** none set by the user.

**Execution policy:** sandboxed source-and-local-only. All target-controlled execution (offline `cargo build/test`, `autq serve` boots, `autq-smoke` runs) happened inside an OS-enforced sandbox: fresh `unshare -rn` network namespace (loopback only, zero external egress), empty allowlisted environment (`env -i`), CPU/memory/process/file-size caps via `prlimit`, wall-clock via `timeout`, writes confined to per-agent scratch directories under `~/security-audit-skill/AutQ/run-1/agents/`. Parent-side artifact promotion followed the skill's no-follow/exclusive-create procedure (`tools/promote.mjs`); documented residual: true openat2 race-safety is unavailable in the Node stdlib, so promotion uses an lstat component walk + `O_NOFOLLOW` with all scratch processes terminated first — disclosed here for honesty; no scratch process was live during any promotion. No deployed endpoint, provider API, live identity, or shared service was ever contacted; the only "live" traffic in the entire run was loopback inside sandboxes.

**Prior runs:** none existed; this is the first audit run for this repo (`~/security-audit-skill/AutQ` was empty). The in-repo ledger `docs/audit-2026-11-15-repo.md` (L1–L21) was treated as author context, never as coverage.

**Deployment evidence:** the machine hosts a local checkout of the designated installed-truth repo (`ahaqqu/vps` at `~/Projects/vps`, tracked-clean at `953a4b5`, provisioning commit `8592a95` = PR #41 per AutQ `docs/DEPLOY.md:29`). Phase 3 used it read-only as owner-observable deployment fact — this converted four would-be `needs_validation` leads into one **confirmed** finding and three **rejected** claims, and sharpened two others. AutQ's `deploy/` trees were audited as what they are: superseded drafts.

**Agent spend:** 46 sub-agent invocations — 4 reconnaissance, 12 hunters (2 waves), 3 coverage critics (post-wave ×2 + distinct final-clean, all clean), 16 Phase-3 candidate verifiers (15 + 1 resumed after a harness timeout), 11 Phase-5 record verifiers. No agent-cap or budget cap was hit; no unit was silently skipped.

**Coverage:** 22 ledger units — **14 covered**, **7 candidate** (all fingerprints resolved to final records below), **1 out_of_scope** (the external ahaqqu/vps repo itself: installed units/vhosts/sudoers/deploy contract live there; a future run diffing it against `deploy/` could convert the remaining draft-drift hygiene notes into deterministic work). The final-clean critic certified complete coverage for the standard profile. This is a **complete single-pass standard run**, not an exhaustive guarantee: no one pass is complete, and one companion domain (external host truth) is out of scope by construction.

**Phase-5 corrections applied (disclosed):** two same-verdict replacements were applied directly — (1) `ratelimit.rs:Scope:classify:callback-route-unclassified` description corrected (the "only audit-writing route outside the limiter" calibration was wrong: `/logout` and `/internal/admin/*` also write outside scopes but are auth-gated; the callback is the only *unauthenticated* one), (2) `src/config.rs:dev-posture-default-and-cookie-secure-parse` blockers narrowed after installed-truth reading (nginx sets HSTS always; port 80 is 301/ACME-only; the decisive fact is the operator-owned env bytes). Neither changed verdict, root cause, trace, observed result, demonstrated impact, or severity.

---

## Security posture summary

AutQ's protocol core is in genuinely strong shape. The OIDC state machine (PKCE S256-only, required `state`/`nonce`, exact redirect match, transactional single-use codes, fail-closed empty-keyring handling, session rotation at login, tombstoned deletion with two-key confirmation) survived deep adversarial review with **zero confirmed protocol-level findings** — every authorization-code, token-minting, Google-upstream, and admin-validation invariant held under hand-tracing and sandboxed reproduction. All confirmed defects live in the **surrounding layers**: request classification (rate-limit scope gaps), process/seal ordering (extractor-before-guard), release engineering (a promotion gate that cannot bind its verdict to the artifact it authorizes), and host topology (one shared service UID across staging and production). Four more leads are real source-level fail-open patterns whose live impact hinges on deployment facts the owner can check in minutes. The overall picture matches the project's own design claims — the risk is not the protocol, it's the plumbing around it.

## Confirmed findings

| # | Severity | Title | Boundary | One-line observed result |
|---|----------|-------|----------|--------------------------|
| 1 | **medium** | HEAD requests bypass every rate-limit scope while axum executes the full GET handlers | anonymous internet → pre-auth endpoints | 20 `HEAD /login/google` calls: zero 429s, 20 fresh session rows; equivalent GETs are 429'd at the second call |
| 2 | **medium** | Un-limited `/login/google/callback` writes one append-only audit row per unauthenticated request | anonymous internet → audit_log | 10 callback GETs → 10 permanent audit rows; `/token` flood contrast produces exactly 1 gated row |
| 3 | **medium** | Staging and production share one UID — a staging compromise reads the production identity store | staging service → production state (installed host truth) | installed units both `User=autq`; both state roots `autq:autq 0700`; `ProtectSystem=strict` blocks writes, not reads |
| 4 | **medium** | Rate-limiter keyed state retains one permanent entry per distinct client IP, never pruned | anonymous internet → process memory | 1000 distinct keys → `len()==1000` after window expiry; only manual `retain_recent()` (never called) clears it |
| 5 | low | Admin seal 404 + denial audit bypassed on POST `/internal/admin/*` (Json extractor rejects before the in-handler guard) | loopback caller → sealed admin plane | malformed POSTs get 415/400/422 naming `client_id`/`google_subject` instead of the sealed 404, with zero audit rows |
| 6 | low | Promotion Gate 2 validates the remote staging server, not the promoted artifact | repo-write actor → production release gate | built `autq-smoke` passes 14/14 (exit 0) against a canned mock that is not any AutQ binary, under two different mock identities |
| 7 | low | `autq-smoke` promotion gate exits 0 while transient transport errors silently skip 5 security-conformance checks | deployment gate assurance | mock drops `/authorize` connections #2–#6 → prober prints "9 checks, 0 failed", exits 0 |

### 1. HEAD bypasses every rate-limit scope — `ratelimit.rs:Scope:classify:HEAD-serves-GET-routes` (medium)

- **Location:** `src/ratelimit.rs:45-53` (exact method equality) + `src/routes/mod.rs:44,48` (`get()` routers); pinned axum 0.8.9 dispatches HEAD to the GET handler (`method_routing.rs:1157-1158`).
- **Lower-trust principal:** any unauthenticated client (`curl -I`).
- **Bounded reproduction:** sandboxed integration test at 1/s budgets — second GET `/authorize` → 429; 20 HEAD `/authorize` → all handler 400s, no 429; 20 HEAD `/login/google` (mock Google leg) → 20×303 with fresh `code_challenge`, `tower_sessions` grows by exactly 20 rows. Artifact: `agents/v3-head-bypass/artifacts/check-output.txt`.
- **Conditions:** ingress proxies all methods (repo draft; installed vhosts have the same proxy-all shape); no authentication.
- **Impact:** the authorize (20/s) and login (5/s) per-IP budgets are void for HEAD; sustained HEAD volume performs un-budgeted registry SELECTs and persists a 7-day-TTL session row per request into the single-writer SQLite store.
- **Priority rationale:** trivial, deterministic, unauthenticated; medium because the effect is budget-voiding + write pressure, not data exposure.
- **Smallest fix:** normalize `HEAD → GET` in `Scope::classify` (recorded `code_changes` in `findings.json`), plus a regression test asserting HEAD is 429'd after the GET budget is exhausted.

### 2. Un-limited callback writes one append-only audit row per unauthenticated request — `ratelimit.rs:Scope:classify:callback-route-unclassified` (medium)

- **Location:** `src/ratelimit.rs:45-53` (no callback arm) + `src/routes/google.rs:118-166` (unconditional `audit::record` on every failure branch) + `src/audit.rs:53` (INSERT, append-only, no prune anywhere).
- **Lower-trust principal:** any unauthenticated client.
- **Bounded reproduction:** 10 callback GETs (no query, no cookie) → 10 `action='login.google'` audit rows, no 429s; contrast: 3 `/token` floods → 2 denials but exactly 1 gated `rate_limit.denied` row. Artifact: `agents/v3-callback-audit/artifacts/check-output.txt`.
- **Conditions:** none beyond network reach — the fail-fast branches do no session or upstream work, so only the INSERT remains.
- **Impact:** operator-owned storage grows permanently (retention ≥ 1 year is intentional); every row contends the single SQLite writer shared with logins/token issuance.
- **Phase-5 calibration (applied):** `/logout` and `/internal/admin/*` also write audit rows outside classified scopes, but both are auth-gated; the callback is the only route where *unauthenticated* volume converts one-to-one into audit growth.
- **Priority rationale:** persistence multiplies a cheap request into permanent cost — textbook amplification; medium because it is availability/storage, not disclosure.
- **Smallest fix:** add a `GoogleCallback` scope to `Scope::classify` (or fold into `GoogleLogin` with adjusted quota); optionally gate the handler's failure-branch audit writes like `deny_audit_gate`.

### 3. Shared UID across staging and production — `systemd:staging-and-prod-units-share-user-autq` (medium)

- **Location (installed truth, `vps-repo/` = `~/Projects/vps`):** `vps-repo/autq-staging/systemd/autq-staging.service:21-22` (`User=autq`, shared account documented as deliberate at `:10-11`), `vps-repo/autq/manifest:112,117` (both state roots `autq:autq 0700`), `vps-repo/autq/bootstrap.sh:135-141` (one user created).
- **Lower-trust principal:** code execution inside the staging instance (reachable via the standing staging-deploy contract — a leaked `AUTQ_STAGING_DEPLOY_KEY` — or any staging RCE).
- **Bounded reproduction (configuration-level):** both installed units read `User=autq`/`Group=autq`; the staging unit's sandbox is `ProtectSystem=strict` + `ReadWritePaths=/var/lib/autq-staging` only — writes to `/var/lib/autq` are namespace-blocked but **reads are unrestricted**, and UID `autq` is the 0700 owner of both roots, so the staging process opens `/var/lib/autq/autq.db` (users, sessions, in-flight codes, client registry, audit log) directly.
- **Conditions:** staging compromise first; prod key forgery NOT demonstrated (root-owned secrets, credential-dir reachability unverified).
- **Impact:** full confidentiality loss of the production identity store conditional on staging compromise — every SSO session cookie is exfiltratable material for fleet-wide impersonation.
- **Priority rationale:** D8 environment separation — an explicit security control — is defeated at the UID layer; impact is high but likelihood requires a prior compromise, so overall medium.
- **Smallest fix (lands in the vps repo):** dedicated `autq-staging` system user (`User=autq-staging` in the installed staging unit, manifest ownership row, bootstrap `useradd`); optionally `ProtectProc=invisible` on both units.

### 4. Governor keyed state never pruned — `ratelimit.rs:Limiters:keyed-state-never-pruned` (medium)

- **Location:** `src/ratelimit.rs:90-103` (keyed limiters, key `scope:client-ip` at `:172`) + absence of any `retain_recent()`/`shrink_to_fit()` call site (grep-verified zero); contrast: the author capped the adjacent `deny_audit_gate` map (`AUDIT_GATE_MAX_KEYS`, `:133`).
- **Lower-trust principal:** any client that can present many distinct source addresses (IPv6-capable host or small botnet; a single IPv4 is bounded).
- **Bounded reproduction:** the exact production limiter type with 1000 distinct keys → `len()==1000`, still 1000 after the quota window expired, 0 only after manual `retain_recent()`. Artifact: `agents/v3-limiter-prune/artifacts/check-output.txt`.
- **Conditions:** fresh keys always pass their fresh quota, so growth is never throttled; the unit's `MemoryMax=256M` + `Restart=on-failure` converts sustained growth into fleet-IdP restart loops rather than host OOM.
- **Impact:** unbounded in-process growth of the single identity provider; honest traffic also leaks slowly (one permanent entry per IP ever seen).
- **Priority rationale:** medium/medium — real shared availability effect, but requires source diversity and the containment caps the blast radius.
- **Smallest fix:** `prune_all()` (retain + shrink over all four scopes) wired into the existing sweeper, plus a `LIMITER_MAX_KEYS` cap mirroring the audit-gate discipline.

### 5. Admin seal bypass on extractor-rejected POSTs — `routes/admin_guard.rs:guard-after-extractor` (low)

- **Location:** `src/routes/admin.rs:73-75,196-198,234-236`, `src/routes/admin_purge.rs:38-40` (fallible `Json` extractor precedes the in-handler `guard()`); axum 0.8.9 resolves extractors before the handler body.
- **Lower-trust principal:** any process with direct reach to the loopback listener (proxied public traffic is 404'd by nginx at both layers, draft and installed).
- **Bounded reproduction:** on an unconfigured deployment, malformed/untyped POSTs → 415/400/422 naming `client_id`/`google_subject` instead of the sealed 404, zero audit rows; on a configured deployment, wrong-bearer + malformed body → 415/400/422 with no denied-audit row; controls hold (well-formed + wrong bearer → 401 + exactly one denied row; GET → sealed 404). Artifact: `agents/v3-admin-guard-seal/artifacts/check-output.txt`.
- **Impact:** surface/schema disclosure + missing denial audit; **no data, secret, or authorization is reachable** — every extractor-passing request still meets the full guard.
- **Priority rationale:** low — the seal's confidentiality value ("do not even reveal that a surface exists") and the every-denial-audited invariant are violated, but only from an already-local position.
- **Smallest fix:** wrap the five admin routes in a sub-router with a `from_fn_with_state` seal layer running `admin_guard::guard` before extraction; handlers drop their in-body guard calls.

### 6. Gate 2 cannot bind its verdict to the promoted artifact — `promote-prod.yml:gate2-precondition-not-bound-to-promoted-artifact` (low)

- **Location:** `.github/workflows/promote-prod.yml:58-61` (probes `https://autq-staging.ahaqqu.com`), `:95` (deploys the artifact); `src/bin/autq-smoke.rs:35` (Args: no expected-build parameter); `src/routes/mod.rs:40-66` + `src/routes/health.rs:20` (no build-identity surface).
- **Lower-trust principal:** an actor with repo write dispatching any ref (the workflow itself advertises `--ref <commit-or-main>`); or the benign staging-lag path.
- **Bounded reproduction:** the built prober passes **14/14 with exit 0 against a canned python mock that is not any AutQ binary**, identical under two different mock identities — by construction the gate verdict carries no information about the artifact. Loopback only. Artifact: `agents/v3-gate2-binding/artifacts/check-output.txt`.
- **Impact (if exploited):** the §8 hard gate authorizes a never-staging-validated binary for the production identity provider; demonstrated impact is the non-bindingness itself, hence overall **low**.
- **Smallest fix:** stamp `AUTQ_BUILD_COMMIT` at build time, serve it in `/healthz`, add `--expected-build` to `autq-smoke` (fail closed on mismatch/absence), pass the SHA in both workflows.

### 7. `autq-smoke` exits 0 with silently skipped conformance checks — `autq-smoke.rs:silent-check-skip-on-transport-error` (low)

- **Location:** `src/bin/autq-smoke.rs:273,290,299,324` (if-let-only arms) + `:368-369` (exit on `failed==0`, no minimum-count check); consumers use exit code only (`deploy-staging.yml:93`, `promote-prod.yml:58,108`).
- **Bounded reproduction:** mock passes discovery/JWKS/bounce then closes `/authorize` #2–#6 → prober prints "9 checks, 0 failed", exits 0. Artifact: `agents/v3-smoke-silent-skip/artifacts/check-output.txt`.
- **Impact:** five rejection properties (unknown-client 400, exact redirect, PKCE-plain, nonce, state) can go unverified in a "green" promotion run; no boundary crossed.
- **Smallest fix:** record a failed `Check` on transport error in every arm; make `finish()` fail when `checks.len() < SCHEDULED`.

## Needs validation (leads, not findings — no severity)

| Fingerprint | Title (short) | Exact blocker | Owner next step |
|---|---|---|---|
| `src/config.rs:dev-posture-default-and-cookie-secure-parse` | Silent dev-posture boot via `AUTQ_ENV` omission; silent Secure/HSTS strip via any `AUTQ_SESSION_COOKIE_SECURE` ≠ `"true"` (locally reproduced: `TRUE/1/yes/padded` all fail open; `__Host-`-without-Secure = browser-rejected cookie = silent sign-in outage) | The effective env bytes (`/etc/autq/autq.env`, `/etc/autq-staging/autq-staging.env`) are root-owned 0600 on the box, outside both repos; templates pin the correct posture and the applier never installs env files | Read both env files on the box + `systemctl cat/show`; `curl -sI https://<host>/login/google \| grep -i set-cookie` |
| `promote-prod.yml:workflow-dispatch-is-sole-prod-approval` | Single write-capable account can dispatch production promotion on any ref; no environment/reviewers/ref guard in-repo | GitHub-hosted settings (actor set, branch protection, plan entitlement) | Review Settings → Collaborators/Environments/branch rules; add `if: refs/heads/main` guard + required green staging run for the same SHA |
| `workflows:third-party-actions-pinned-by-mutable-tag` | 12 `uses:` refs (5 actions) at mutable tags in credential-holding workflows | Hosted Actions policy + upstream tag mutability | Pin all 12 refs to commit SHAs; review Settings → Actions allowlist; add a SHA-pinning lint to CI |
| `time-anchor:epoch-zero-fail-open-fallback` | `now_ms()`/`now_unix()` fail open to 0 (predicate demonstrated: lapsed code consumed at anchor 0, rejected at real anchor); session-cap and tombstone guards vacated during a pre-epoch window | Whether the host can ever present a pre-epoch clock (installed units order only `After=network-online.target` — plausible, not established; sandbox cannot virtualize `CLOCK_REALTIME`) | `timedatectl` clock discipline on the box; optional staging-only RTC-reset rehearsal; cheap hardening: order units after `time-sync.target` and make the anchors abort per the repo's own `util.rs:14-15` precedent |

Full details in [NEEDS-VALIDATION.md](NEEDS-VALIDATION.md).

## Rejected claims (retained so they are not re-raised without new evidence)

`systemd:unit-drafts-lack-umask-state-db-default-perms` (installed units set `UMask=0077` from the provisioning commit; applier pins 0700 state roots), `ratelimit.rs:bucket_ip:XFF-one-hop-trust` (both installed vhosts overwrite XFF with `$remote_addr` and seal `/internal/`; Cloudflare is DNS-only), `sudoers:fragment-does-not-authorize-vps-deploy-contract` (installed grants authorize exactly the per-environment `vps-deploy` contract; ownership check implemented), `nginx:ingress-port-drift-8080-8081-vs-8090-8091-staging-vhost-absent` (installed staging vhost exists with every prod-draft control; 8080/8081 are DokumenQ's ports). All four were refuted by the locally available installed-truth repo, not assumed away.

## Hardening notes (non-findings, from the hunters' ledgers)

Highlights from ~60 recorded notes (full list in `coverage-ledger.json` `hardening_notes`): grant kill-switch is not re-checked inside the code-consume transaction (check-then-act at issuance); registered redirect URIs may contain `#`/control chars (fragment-unaware separator logic; RFC 6749 §3.1.2); admin 201 secret response lacks `Cache-Control: no-store`; `set_grant` accepts nonexistent subjects/clients and always echoes success; keygen accepts 1024-bit RSA and key loading has no modulus floor; `Config` derives `Debug` including secrets (no current call site prints it); boot logs `AUTQ_DB_URL` verbatim; `session_owners` rows and tombstone history grow without cleanup paths; keyring "newest signs" equals filename order on a fresh DB; `AUTQ_PUBLIC_URL` gets no scheme validation; tower-sessions expiry sweeper dies permanently on first DB error; `.gitignore` lacks `*.pem`/`*.key` patterns while `keygen --out` writes real keys; `cargo` builds omit `--locked` in CI/release; `read_key_file` silently truncates; state≥16 has no maximum; `auth_time` falls back to mint time on a transient read error.

**Positive patterns worth keeping:** transactional affected-row-count verdicts everywhere (no read-then-write); fail-closed empty-keyring on every protocol surface; session-id rotation before any authenticated write; HMAC-truncated `subject_tag` in audit (never raw `sub`); two-key purge confirmation with in-transaction re-select; 0600-from-creation keygen; the whole SQL layer bind-only; and the test seam itself (real router over in-process SQLite, only Google mocked) is what made sandboxed confirmation of every finding possible.

## Coverage summary

Ledger: **22 units** — 14 `covered`, 7 `candidate` (all 15 fingerprints carried to independent Phase-3 validation and final Phase-5 verification), 1 `out_of_scope` (external ahaqqu/vps repo — recorded with reason for future runs). Hunters: 12 across 2 waves; critics: wave-1 post-wave (accepted 1 unit → hunted in wave 2), wave-2 post-wave (clean), distinct final-clean critic (clean — coverage certified). Validators: `validate-findings.cjs` PASS (15 records), `validate-coverage-ledger.cjs` PASS (22 units) after every update, including post-Phase-5. Deferred/blocked: none. Every candidate got an independent disposition; nothing was silently dropped.
