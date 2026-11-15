# FINDINGS-DETAIL — confirmed medium records (run 1, source ref b4b03a2)

Each section: ordered trace, dummy attacker/principal, native reproduction (as executed in the run's sandbox), observed output, the invariant it proves, conditions/containment, and the smallest source fix with its regression case. All executions were loopback-only inside the `unshare -rn` sandbox (empty `env -i` allowlist, prlimit caps); nothing touched any deployed host.

---

## 1. `ratelimit.rs:Scope:classify:HEAD-serves-GET-routes` — HEAD requests bypass every rate-limit scope

**Ordered trace**
1. `entrypoint` — `deploy/nginx/autq.conf:34` (`location /` proxies all methods): anonymous internet client sends `HEAD` to `/authorize` or `/login/google`.
2. `propagation` — `src/ratelimit.rs:47,49` (`m == Method::GET` exact equality): HEAD matches no scope; `src/ratelimit.rs:159-161` forwards unclassified requests with **no limiter consulted**.
3. `propagation` — `src/routes/mod.rs:44,48` (`get(...)` routers): pinned axum 0.8.9 (`method_routing.rs:1157-1158` `call!(req, HEAD, get)`) dispatches HEAD into the full GET handler, stripping only the body (`route.rs:169-171`).
4. `sink` — `src/routes/google.rs:63-85`: per HEAD request, PKCE/CSRF/nonce minted and five session-stash writes persist **one new `tower_sessions` row** (7-day sliding TTL; 60s sweeper deletes only after expiry); `src/routes/authorize.rs:38`: per HEAD `/authorize`, the client-registry SELECT runs.

**Attacker / affected resource:** unauthenticated internet client vs the two pre-auth endpoints and the single-writer SQLite store.

**Reproduction (native interface: HTTP via the in-process router, sandboxed)**
- Scratch copy + warm cargo artifacts; budgets retuned to 1/s via the `tests/hardening.rs:215-222` config-clone pattern; mock Google leg on loopback.
- `cargo test --offline --locked --test v3_head_bypass -j 2` (test source recorded in the promoted artifact).
- Payloads: `GET /authorize?client_id=probe-head-zzz` ×2; `HEAD` same URI ×20; `GET /login/google` ×2; `HEAD /login/google` ×20.

**Observed output**
- Test 1: second GET → **429** (`error=rate_limited`, `Retry-After: 1`); all 20 HEADs → handler 400, **never 429**.
- Test 2: first GET → 303, `tower_sessions` +1 row; second GET → 429, row count unchanged; 20 HEADs → 20×303 with 20 **distinct** authorization URLs and `code_challenge` values, `tower_sessions` **+20 rows**.
- Full suite stayed green with the new tests. Artifact: `agents/v3-head-bypass/artifacts/check-output.txt`.

**Invariant proved:** every request that executes a scoped handler must consume that scope's per-IP budget (§4.9 item 3). axum's HEAD→GET dispatch + exact-equality classification void it.

**Conditions / containment:** ingress must proxy HEAD (both draft and installed vhosts do); no auth; no in-app prevention layer exists (sessions/secure-headers don't classify methods).

**Smallest fix + regression:** normalize HEAD to GET in `Scope::classify` (patch in `findings.json` → `remediation.code_changes`); regression: after exhausting the GET budget, `HEAD` must return 429.

---

## 2. `ratelimit.rs:Scope:classify:callback-route-unclassified` — unauthenticated callback floods the append-only audit log

**Ordered trace**
1. `entrypoint` — `src/routes/mod.rs:45`: `GET /login/google/callback` is public; `src/ratelimit.rs:45-53` has no arm for it → `:158-161` passes it through with no bucket and no deny gate.
2. `propagation` — `src/google.rs:124-138`: no/unsatisfiable query fails fast (`Upstream("missing code")` / `Csrf`) before session reads or upstream calls.
3. `propagation` — `src/routes/google.rs:118-166`: every `Err` branch calls `audit::record` **unconditionally** (no equivalent of the middleware's once-per-(scope,ip)-per-10s gate, `src/ratelimit.rs:132-155`).
4. `sink` — `src/audit.rs:53-66`: one `INSERT INTO audit_log` per request; append-only by design (`migrations/0001_audit_log.sql`, retention ≥ 1 year, no DELETE/UPDATE anywhere; the hourly sweeper covers codes and tombstones only).

**Attacker / affected resource:** unauthenticated internet client vs operator-owned storage and the single SQLite writer.

**Reproduction (HTTP via in-process router, sandboxed)**
- Standard `tests/support` fixture (mock Google on loopback, isolated shared-cache SQLite); `cargo test --offline --locked --test audit_callback_flood -j 2`.
- Payloads: `GET /login/google/callback` (no query, no cookie) ×10; contrast: `POST /token` ×3 at 1/s quota.

**Observed output**
- 10/10 callbacks → 303, **none 429**; `audit::recent` shows exactly **10** `action='login.google'` rows, all `result='error'`, zero `rate_limit.denied` rows — one INSERT per request, ungated.
- Contrast: two 429 denials but **exactly one** gated `rate_limit.denied` audit row.
- Artifact: `agents/v3-callback-audit/artifacts/check-output.txt`.

**Invariant proved:** the middleware's own stated invariant (`src/ratelimit.rs:180-183`: an unauthenticated flood cannot amplify into audit_log growth — "the trail records the *event*, not each packet") must cover every unauthenticated audit-writing route. Calibration (Phase-5-corrected): `/logout` and `/internal/admin/*` also write outside scopes but are auth-gated; the callback is the only *unauthenticated* one.

**Conditions / containment:** none beyond throughput; append-only retention is intentional and must not be weakened.

**Smallest fix + regression:** add a `GoogleCallback` scope to `Scope::classify` (+ enum/name/quota/limiter entries); defense-in-depth: gate failure-branch audit writes per (branch, ip) window. Regression: 10 callback GETs after budget exhaustion → 429s and no new audit rows.

---

## 3. `systemd:staging-and-prod-units-share-user-autq` — one UID across staging and production (`vps-repo/` = `~/Projects/vps`, the declared installed host truth)

**Ordered trace**
1. `entrypoint` — `vps-repo/autq-staging/systemd/autq-staging.service:21-22`: installed staging unit runs `User=autq`/`Group=autq` (header `:10-11` documents the shared account as deliberate: "ownership separation comes from the disjoint directories, not from separate uids").
2. `propagation` — `vps-repo/autq/manifest:112,117`: applier pins **both** state roots `autq:autq 0700`; `vps-repo/autq/bootstrap.sh:135-141`: exactly one system user created. UID `autq` is the 0700 **owner of both roots**.
3. `propagation` — `vps-repo/autq-staging/systemd/autq-staging.service:33,53`: staging sandbox is `ProtectSystem=strict` + `ReadWritePaths=/var/lib/autq-staging` — **blocks writes outside, restricts no reads**; neither unit sets `InaccessiblePaths`/`ProtectProc`/`PrivateUsers` (full unit read confirmed during Phase-5).
4. `sink` — `vps-repo/autq/systemd/autq.service:58` + `deploy/env/autq.env.example:15`: `/var/lib/autq/autq.db` holds production users, `session_owners` + `tower_sessions` rows (same pool, `src/main.rs:128`), in-flight codes, client registry, audit log — fully readable by a UID-`autq` staging process.

**Attacker / affected resource:** code execution inside staging (standing path: the staging deploy contract itself — a leaked `AUTQ_STAGING_DEPLOY_KEY` swaps and restarts an arbitrary staging binary; or any staging RCE) vs the **entire production identity store**.

**Reproduction (configuration-level, from the installed truth)**
- Payloads: (a) ship a backdoored staging binary through the documented contract (`rsync autq.tar.gz autq-staging-deploy@box:/srv/vps-incoming/ && ssh autq-staging-deploy 'sudo -n /usr/local/sbin/vps-deploy autq-staging'`); (b) as UID autq: open `/var/lib/autq/autq.db` (+ `-wal`/`-shm`) with any SQLite reader.
- This run did **not** execute against the box; the demonstrated facts are the installed configuration lines above (read and line-verified from the provisioning-era checkout, `953a4b5`; provisioning commit `8592a95` = PR #41 matches `docs/DEPLOY.md:29`).

**Observed output:** both installed units carry `User=autq`/`Group=autq`; manifest pins both roots `autq:autq 0700`; no second service user exists anywhere in the vps repo; no read-restricting unit option exists in either unit. Consequence: a staging process reads the full production identity store; writes to prod stay namespace-blocked; prod key forgery is **not** demonstrated (root-owned secrets; `/run/credentials` cross-unit reachability unverified).

**Invariant proved:** D8 environment separation (`AutQ deploy/systemd/autq-staging.service:3-6`, `docs/STAGING.md:3-8`, `vps-repo/autq-staging/manifest:5-9`) — a staging compromise must not reach production state. The UID layer defeats the state-confidentiality half of that control.

**Conditions / containment:** requires the staging-compromise prerequisite; `/proc/<pid>/root` write and credential-dir escalations are undemonstrated runtime contingencies.

**Smallest fix + regression (lands in the vps repo):** dedicated `autq-staging` system user (`useradd --system` in bootstrap, `User=autq-staging` in the installed staging unit, manifest row `dir|/var/lib/autq-staging|autq-staging|autq-staging|700`, `chown -R` the staging root); optional `ProtectProc=invisible` on both units. Regression: after re-apply, `systemctl show -p User autq autq-staging` must show distinct UIDs and `stat` must show distinct owners on the two state roots.

---

## 4. `ratelimit.rs:Limiters:keyed-state-never-pruned` — limiter state grows one permanent entry per distinct client IP

**Ordered trace**
1. `entrypoint` — `src/routes/mod.rs:70`: anonymous HTTP to any classified route enters the rate-limit middleware.
2. `propagation` — `src/ratelimit.rs:112-126` + `:171-172`: bucket key = `"{scope}:{client_ip}"` — unbounded cardinality dimension.
3. `propagation` — `src/ratelimit.rs:176` → governor 0.10.4 `measure_and_replace` (`state/keyed/dashmap.rs:30` `entry(key).or_default()`): one permanent entry per unseen key; fresh keys always have a full burst, so growth is never throttled.
4. `sink` — `src/state.rs:52` + `src/ratelimit.rs:90-103`: limiters live for process lifetime; grep proves **zero** `retain_recent`/`shrink_to_fit` call sites in src/tests; sweepers (`src/routes/mod.rs:85-115`) touch only DB rows. Contrast: the author capped the adjacent audit-gate map (`AUDIT_GATE_MAX_KEYS`, `src/ratelimit.rs:133,145-147`).

**Attacker / affected resource:** any client with source diversity (IPv6-capable host / small botnet; single IPv4 is bounded) vs the single IdP process's memory.

**Reproduction (in-process, sandboxed)**
- Add the `#[cfg(test)]` test `governor_keyed_state_never_prunes_expired_keys` (text in the promoted artifact) to scratch `src/ratelimit.rs`, building the exact production type (`RateLimiter::keyed` / `DashMapStateStore`); `cargo test --offline --locked --lib -j 2`.

**Observed output:** 1000 distinct keys → `len() == 1000`; after sleeping 1.5s (window expired, no housekeeping) → **still 1000**; after manual `retain_recent()` past the ~2s prunability point → **0**. Governor semantics verified against the pinned registry source (`keyed.rs:217,232,243,251`). Artifact: `agents/v3-limiter-prune/artifacts/check-output.txt`.

**Invariant proved:** attacker-influenceable keyed state must be bounded (the discipline the author applied to `deny_audit_gate` but not the governor stores).

**Conditions / containment:** installed `MemoryMax` + `Restart=on-failure` convert sustained growth into fleet-IdP kill+restart loops (SSO outage windows) rather than host OOM; restart resets the leak; honest traffic also leaks slowly.

**Smallest fix + regression:** `Limiters::prune_all()` (retain + shrink over `self.inner.values()`) wired into the sweeper, plus a `LIMITER_MAX_KEYS` cap; store keys as `IpAddr` not `String`. Regression: after 1000 distinct keys and one sweep cycle, `len()` must drop.
