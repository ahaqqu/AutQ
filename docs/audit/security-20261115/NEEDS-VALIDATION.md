# NEEDS-VALIDATION — unresolved leads (run 1)

These are source-grounded candidates whose decisive fact sits outside source/local observation. They are **prioritized leads without severity** — not findings. Each has had its in-app half proven where possible; what remains is a single, named, owner-observable fact. `vps-repo/` = `~/Projects/vps` (declared installed-truth checkout).

---

## NV-1 · `src/config.rs:dev-posture-default-and-cookie-secure-parse` — silent posture downgrade via env omission or a non-`"true"` cookie flag

**Source trace (verified + locally reproduced):** `src/config.rs:114` (`AUTQ_ENV` defaults to `dev` when unset/empty) → `:176-180` (`AUTQ_SESSION_COOKIE_SECURE` true only for the exact string `"true"`; `TRUE/1/yes/' false'/' true'` all silently `false`) → `:123` (dev branch: ephemeral audit key, production gating off) → `src/routes/mod.rs:31` (Set-Cookie without `Secure`) + `src/secure_headers.rs:63-68` (HSTS suppressed). Contrast: bad `AUTQ_ENV` is a fatal boot error (`:45,:115` — the fail-closed pattern the flag parse lacks).

**Verified evidence (sandbox, `agents/v3-config-posture/artifacts/check-output.txt`):** three real `autq serve` boots + curl: production default → HSTS present; production + `TRUE` → boots cleanly, HSTS **absent**; `AUTQ_ENV` unset with full production fixtures → boots as Dev, `Set-Cookie: autq_session=…` (no `__Host-`, no `Secure`, browser-accepted); oneshot: `__Host-autq_session` without `Secure` (RFC 6265bis-invalid → browsers reject the cookie entirely = **silent sign-in outage**). Phase-5 deployment truth: installed vhosts set `Strict-Transport-Security always` themselves (`vps-repo/autq/nginx/autq.conf:28`, staging twin `:24`) so nginx masks the *header* half externally, but Set-Cookie is proxied verbatim and port 80 (301/ACME-only, `vps-repo/autq/nginx/autq.conf:65`) still receives request-side cookies.

**Exact blocker:** the effective values of `AUTQ_ENV` and `AUTQ_SESSION_COOKIE_SECURE` exist only as root-owned 0600 bytes in `/etc/autq/autq.env` and `/etc/autq-staging/autq-staging.env` on the box — outside both repos. The vps repo holds templates only (`env|/etc/autq/autq.env` is a gate row the applier never installs, `vps-repo/autq/manifest:39`; `bootstrap.sh:165` seeds once from the template and keeps existing bytes). Repo truth pins the hardened posture; a live downgrade requires a post-bootstrap manual edit — whether one exists is owner-observable only.

**Boundary / possible concrete result:** operator's own staging/production hosts vs their browsers — a silent loss of transport binding for the SSO session cookie (or a full silent sign-in outage in the `__Host-` typo case).

**Resolution plan:**
- **Local:** done (artifact above). The app-level fail-open is fully established; nothing further local.
- **Owner-observed (own host, non-destructive):** read both env files + `systemctl cat/show` both units — confirm `AUTQ_ENV` is exactly `production`/`staging` and the flag is absent or exactly `"true"`; diff live env vs the bootstrap seed (drift beyond the Google client id is what needs review); `curl -sI https://<prod-host>/login/google | grep -i set-cookie` (one unauthenticated GET) shows the live cookie attributes; `nginx -T` to confirm the vhost matches repo truth.
- **Smallest hardening regardless:** parse `AUTQ_SESSION_COOKIE_SECURE` strictly (reject unrecognized present values, mirroring `Environment::parse`) and refuse `secure=false` in staging/production without an explicit escape flag.

---

## NV-2 · `promote-prod.yml:workflow-dispatch-is-sole-prod-approval` — production promotion has no in-repo approval gate

**Source trace (verified):** `promote-prod.yml:1-3` (header: "the manual dispatch IS the approval — required-reviewers environment rules need a paid plan for private repos") → `:9` (`gh workflow run promote-prod --ref <commit-or-main>` advertised) → `:18-19` (bare `workflow_dispatch`, no ref filter/environment) → `:63-66` (`deploy-prod needs: [build, gate-2-precondition]`, no `environment:` key, no `if:` guards anywhere) → `:95` (`ssh autq-deploy 'sudo -n /usr/local/sbin/vps-deploy autq'`). `.github/` contains only the three workflows (no CODEOWNERS); `docs/STAGING.md:34` lists three technical gates, no second-person step. `permissions: contents: read` scopes the token, not dispatch authorization; GitHub's `workflow_dispatch` requires write access, so the in-repo actor set is *any write-capable account*.

**Exact blocker:** GitHub-hosted settings — the write-capable actor set (collaborators/teams), branch protection/rulesets on `main`, and whether the plan now supports environment required-reviewers (the header's plan claim may be stale). None is observable from either repository.

**Boundary / possible concrete result:** repo write access vs the production identity-provider deployment — one compromised or mistaken account reaches production with no second-person review in-repo. (Related but distinct: the *separate confirmed* finding that the Gate 2 precondition cannot bind its verdict to the promoted artifact.)

**Resolution plan:**
- **Local:** done (source render; `agents/v3-prod-approval/artifacts/check-output.txt`). Nothing further is locally checkable.
- **Owner-observed (GitHub settings, read-only):** enumerate who holds write+; check branch protection/rulesets on `main`; check plan entitlement for environment reviewers. Then add the smallest compensating control: `if: github.ref == 'refs/heads/main'` on `deploy-prod` + branch protection, or `environment: production` with required reviewers, plus a required green `deploy-staging` run for the same SHA.

---

## NV-3 · `workflows:third-party-actions-pinned-by-mutable-tag` — deploy workflows execute third-party actions at mutable tags

**Source trace (verified):** 12 `uses:` refs across the three workflows, 5 distinct pairs, none a 40-hex SHA — `actions/checkout@v4` (ci.yml:12, deploy-staging.yml:35, promote-prod.yml:34), `actions/upload-artifact@v4` (deploy-staging.yml:38, promote-prod.yml:37), `actions/download-artifact@v4` (deploy-staging.yml:51,87; promote-prod.yml:52,68,102), `dtolnay/rust-toolchain@stable` (ci.yml:14), `Swatinem/rust-cache@v2` (ci.yml:18). `download-artifact@v4` at promote-prod.yml:68 runs in the same `deploy-prod` job that materializes `AUTQ_DEPLOY_KEY` (:73) and rsyncs the artifact (:93); `upload-artifact@v4` packages `target/release/autq` in the build job. In-repo containment (`permissions: contents: read`) limits the GITHUB_TOKEN only — third-party action code executes unconfined in its step. ci.yml has no `permissions:` block at all.

**Exact blocker:** GitHub-hosted facts (allowed-actions policy, repo visibility/role model, branch/environment protection) and third-party facts (whether the five upstream tags are movable/compromised). Nothing in-repo answers them (`.github/` has no settings.yml/CODEOWNERS/allowlist).

**Boundary / possible concrete result:** upstream action repo (or GitHub-hosted policy weakness) → code execution in the artifact-producing job (binary tampering before upload) and the deploy-key-holding job (key exfiltration; backdoored binary reaching the box).

**Resolution plan:**
- **Local:** done (enumeration; `agents/v3-action-pinning/artifacts/check-output.txt`). Add a CI lint failing any `uses:` ref that is not a full 40-hex SHA.
- **Owner-observed:** pin all 12 refs to commit SHAs (verify each tag's current SHA at pin time; record the mapping in comments); review Settings → Actions → General allowlist; review Environments/branch rulesets and repo visibility.

---

## NV-4 · `time-anchor:epoch-zero-fail-open-fallback` — time anchors fail open to epoch zero instead of aborting

**Source trace (verified):** `src/oidc/token.rs:35` and `src/util/time.rs:20` (`unwrap_or(0)` on pre-epoch clock) + `src/util/time.rs:11` (1970 sentinel on format failure) → `src/routes/authorize.rs:172` / `token_authcode.rs:78,236` (anchor as mint/consume clock) → `src/store/codes.rs:97` (consume predicate `expires_at >= ?` satisfied by **every** persisted code when `?` = 0 — a lapsed code regains consumability; commit at `token_authcode.rs:240-242` makes it permanent, so this variant does not self-heal). Same window: session absolute cap a saturated no-op (`home.rs:47`, self-heals at recovery) and a tombstone written in-window is dead at recovery (`deletions.rs:116,144`). Contradicts the repo's own abort precedent (`src/util.rs:14-15,:50-51`).

**Verified evidence (sandbox, `agents/v3-time-anchor/artifacts/check-output.txt`):** parameterized demo — identical lapsed code (`expires_at = real_now − 10`): verdict **false** at the real anchor (control), **true with committed `consumed=1`** at anchor 0. The anchors are settled zero-arg `SystemTime` readers — no protocol input reaches them, so this is not attacker-reachable; the affected principal is the operator's own deployment.

**Exact blocker:** whether the installed host can present a pre-epoch clock to the process (RTC failure, timesync loss at boot). Source adds plausibility only: the installed units order `After=network-online.target` with **no `time-sync.target` ordering** anywhere in either repo (`vps-repo/autq/systemd/autq.service:15-16`, staging twin) — plausible, not established. The sandbox cannot settle it: time namespaces virtualize only monotonic clocks, and clock-setting needs `CAP_SYS_TIME`.

**Boundary / possible concrete result:** degraded OS clock window vs the operator's own deployment — code-TTL enforcement vacated (self-inflicted token issuance on lapsed codes), 90-day anti-resurrection guard collapsed for in-window purges, session cap unenforced in-window (self-heals).

**Resolution plan:**
- **Local:** done (parameterized demo). Optional further local work: a scratch-only clock-seam refactor to pin the session-cap/tombstone variants.
- **Owner-observed (own host, non-destructive):** `timedatectl` — NTP active+synchronized, RTC not pre-epoch after power loss; if a pre-epoch boot window is plausible, rehearse **on the owner's own staging only** (broken timesync or RTC reset at boot → one OIDC round-trip → observe whether `/token` accepts a >60s-lapsed code during the window; restore time afterward). Never rehearse against production data.
- **Cheap hardening regardless (both repos' units):** add `After=time-sync.target` + `Wants=time-sync.target`; in `src/`: make the three anchors abort on failure per the `util.rs:14-15` precedent (or return `Result` and fail the request), and fold `token::now_unix` under the shared `util::time` module it duplicates.

---

*All four leads keep their fingerprints across hunter → validator → record states. None carries severity. The two other deployment-side candidates from wave 1 (XFF one-hop trust; sudoers/nginx draft drift) were **rejected** during validation when the installed truth refuted them — see `findings.json` (rejected records) so they are not re-raised without changed evidence.*
