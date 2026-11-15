# Audit — repo — 2026-11-15

Scope: whole repo, lens `all`, HEAD `5df206a`. Method: inventory scan (22 strong-signal
files), two read-only evidence subagents (states+comments; structure+docs, ≤25 files
each), one depth pass on three machines. Read-only run — this report is the only file
it creates. Findings carry a reason and a replacement; the owner routes each by ID.

## Verdict

- **UX** — sound: every failure a user meets has a named surface; the one gap is
  `authorize.rs:71`, which strands them on raw JSON mid-redirect-flow (L9).
- **DX** — good: guards centralized, route-table↔test drift zero; `config.rs` (433
  lines) breaches the ≤300 rule and mixes four concerns (L10).
- **AX** — the two protocol machines (authorization-code verdict, session lifecycle)
  are implicit: state lives in independently-optional session keys and stale snapshot
  reads, so "what if X" requires reading every handler.

## Ledger

| ID | file:line | finding | why it matters | what instead |
|----|-----------|---------|----------------|--------------|
| L1 | src/store/codes.rs:88 | consume UPDATE checks only `consumed=0`; expiry last checked on a snapshot outside the tx (src/routes/token_authcode.rs:83) | a code whose 60s TTL lapses between read and commit is consumed and minted anyway | fold expiry into the predicate: `AND expires_at >= ?` |
| L2 | src/routes/token_authcode.rs:123-126 | `Ok(None)` conflates replay, purged identity, empty keyring — all audited `code_replay` | the audit lies in two of the three cases; ops misreads an outage as attack | return an outcome enum; derive the audit reason from it |
| L3 | tests/oidc_core.rs:374 | single-use invariant tested sequentially only | the §4.9-13 race is unowned; a refactor could regress CI-silently | concurrent `tokio::join` double-exchange: exactly one 200, one invalid_grant |
| L4 | src/oidc/client_auth.rs:185 | `iat` not in `required_spec_claims`; `:206` computes `exp−exp=0` without it | the ≤1h assertion window (docstring `:15`, RFC 7523 §5.2 posture) is bypassable; replay window becomes exp-bound (weeks) | add `"iat"` to `required_spec_claims` |
| L5 | src/store/grants.rs:23 | guard is `!= "denied"`; migrations/0008_app_grants.sql has no CHECK | the per-app kill switch fails open on any unknown value — contradicts §4.9-1 | test `== "allow"` + `CHECK status IN ('allow','denied')` (M3) |
| L6 | src/routes/home.rs:31 | cap runs only `if let Some(created_ms)`; the layer re-saves on every touch (src/routes/mod.rs:36) | an authenticated session missing CREATED_AT slides forever — no absolute cap (§4.5) | USER_ID present ∧ CREATED_AT absent → destroy, return None (M2) |
| L7 | src/routes/google.rs:311 | owner bind skipped silently when `session.id()` is None after the forced save (`:302-310`) | an owner-less session is invisible to the deletion cascade (src/store/deletions.rs:60-64). Note: users.id is AUTOINCREMENT (migrations/0002), so id-reuse resurrection is impossible — defense-in-depth, not a live bug | `id()==None` after save → hard callback error (M2) |
| L8 | src/routes/home.rs:101 | logout audits `user_id.to_string()`; login/purge tag the ULID sub (src/routes/google.rs:323, src/routes/admin_purge.rs:80) | one person has two unjoinable audit tags — subject correlation broken | fetch `user.sub` before delete; tag it |
| L9 | src/routes/authorize.rs:71 | keyring-empty returns a direct 400 after redirect validation; same for insert failure (`:187-190`) | violates the module contract (`:8-10`): post-validation errors redirect with `error=`; the RP never learns, `state` orphaned | route through `protocol_error("server_error", …)` |
| L10 | src/config.rs:1-433 | env parsing + secret-file IO + keyring wiring + envfile loader in one file (399 non-test lines) | breaches AGENTS.md rule 7; secret handling is the most-audited surface | split src/secrets.rs (IO/0600 policy) + src/envfile.rs (loader) |
| L11 | src/routes/google.rs:1-338 | the ~150-line `process_callback` protocol core lives in the route module | rule 7 breach; upstream-leg logic belongs beside src/google.rs | move `process_callback`/`CallbackError` into src/google.rs |
| L12 | tests/oidc_core.rs:1-811 (+6 more) | seven test files >300 lines while AGENTS.md rule 7 is unqualified | the suite violates its own repo rule as written | scope rule 7 to src/ in AGENTS.md; split oidc_core by flow stage |
| L13 | src/ratelimit.rs:129-152 | deny-audit gate is a process-global `OnceLock<Mutex<HashMap>>` | hidden singleton; "limiters built at construction" (src/state.rs:23-25) is false; untestable in isolation | hang the gate map off `Limiters` |
| L14 | src/routes/mod.rs:99-115 | retention sweep is in-process hourly; nothing sweeps when the server is stopped | tombstone retention (90d) is silently tied to uptime; docs/RUNBOOK-account-deletion.md:69-71 claims a standalone daily timer | document the coupling; optionally add an `autq sweep` subcommand |
| L15 | Cargo.toml:12 | tower-http `timeout` feature enabled; no TimeoutLayer or body limit anywhere in src | dead flag defeats the lean-deps audit; docs/ENTERPRISE_ARCHITECTURE.md:138 claims both exist | drop the feature or add the layer |
| L16 | src/util.rs:60-63 | the "constant-time-ish" doc sits on `pub mod time;`; `ct_eq` is at `:81` | rustdoc attaches the wrong docs to the time module | move the comment onto `ct_eq` |
| L17 | src/routes/admin_guard.rs:90-93 | PeerInfo doc duplicated verbatim on consecutive lines | copy-paste noise in a security module | delete the duplicate |
| L18 | src/audit.rs:73 | comment promises oldest-first; the SQL at `:77` is `ORDER BY id DESC` | every consumer reads the reverse order the doc promises | rewrite: "newest first (id DESC)" |
| L19 | src/routes/token_authcode.rs:172 | "config reload" branch trigger is fictional — config is a boot-time Arc (src/state.rs:17), no reload path exists | a dead guard with a wrong reason invites cargo-cult | rewrite: defense-in-depth; keyring-empty is already blocked at /authorize |
| L20 | src/ratelimit.rs:8-13 | the XFF-safety claim cites an nginx overwrite no repo artifact backs | with the common append-mode `proxy_add_x_forwarded_for`, bucket keys are client-spoofable | rewrite: safe iff `proxy_set_header X-Forwarded-For $remote_addr`; verify in ahaqqu/vps |
| L21 | tests/oidc_core.rs (gap) | the `plain`-rejected-at-/authorize claim (src/routes/token_authcode.rs:4-8) is owned by no end-to-end test | a cross-module invariant no test owns can drift silently | add a `code_challenge_method=plain` rejection assertion |

## Machines

### M1 — authorization-code verdict — `adopt` (recommended)

```
src/store/codes.rs:86-93 · src/routes/token_authcode.rs:78-126
  BEFORE (implicit)                      AFTER (explicit)
  snapshot read → guard ladder           verdict = ONE UPDATE
  consumed?/expired?/client?/PKCE?       WHERE consumed=0 AND expires_at>=now
  (expiry decided on stale data)         → {issued|replay|expired|identity_gone|no_key}
  tx flips consumed=0→1 only             audit reason derives from the outcome
```

Transition table: `issued |exchange| consumed=0 ∧ expires_at≥now ∧ client/redirect/PKCE
match → consumed, mint+audit ok`; `issued |late exchange| expires_at<now →
invalid_grant, no token`; `consumed |replay| → invalid_grant + code_replay audit`;
`issued |identity purged| → invalid_grant + identity_purged audit, code NOT burned`.
Migration map: schema unchanged; every existing row maps by (consumed, expires_at);
unknown values impossible (NOT NULL). Proof of no change: tests/oidc_core.rs replay and
expiry tests stay green; new: L3 concurrency test, late-expiry exchange test.
delta: removes the stale-snapshot bug class and the misattributed audit. Cost: one
predicate, one enum, two tests. UX <+> DX <+> AX <+>

### M2 — SSO session lifecycle — `adopt` (recommended)

```
src/routes/home.rs:26-47 · src/routes/google.rs:289-315 · src/routes/mod.rs:34-38
  BEFORE                                  AFTER
  authenticated = USER_ID present         authenticated = ONE tuple key
  CREATED_AT optional → cap skippable     (user_id, created_at); partial → destroy
  owner bind best-effort (if-let)         owner bind = hard error
  logout tags numeric id (home.rs:101)    logout tags user.sub
```

Transition table: `anonymous |login ok| → authenticated(tuple written atomically, id
rotated, owner row bound)`; `authenticated |read| partial tuple → destroyed, anonymous`;
`authenticated |read| cap elapsed → destroyed`; `authenticated |logout| → unbound +
destroyed + audited with sub`; `user purged |cascade| → owner rows + blobs removed`.
Migration map: legacy partial sessions (pre-marker) die on next read — one re-login.
Proof of no change: tests/login.rs and tests/deletion_cascade.rs stay green; new:
missing-CREATED_AT destroys the session. delta: partial authenticated state stops being
representable; the cap and the cascade cannot be skipped. Cost: login write, two
readers, session_keys.rs. UX <+> DX <+> AX <+>

### M3 — per-app grant kill-switch — `adopt` (recommended)

```
src/store/grants.rs:23 · migrations/0008_app_grants.sql
  BEFORE                        AFTER
  status: any text, no CHECK    CHECK status IN ('allow','denied')
  allowed = s != "denied"       allowed = s == "allow"  (unknown → deny)
```

Migration map: the only writer validates its input, so existing rows map 1:1;
unknown/corrupt values → denied (fail closed). Proof: a test asserting a "ALLOW" row
denies. delta: the switch fails closed. Cost: one guard line + a CHECK migration
(SQLite table rebuild). UX <+> DX <+> AX <+>

## Docs

| claim (doc:line) | tested at HEAD | verdict | replacement |
|------------------|----------------|---------|-------------|
| EA:168-169 v1 surface has `GET /userinfo`, `GET /logout` + RP-initiated | routes/mod.rs:40-66 has neither; discovery.rs:2-5 and tests/oidc_core.rs:213-214 assert absence | rewrite | "no /userinfo (D5); POST /logout ends the SSO session; RP-initiated logout deferred" |
| EA:138 tower-http trace+timeout+body-limit | only TraceLayer wired (routes/mod.rs:76); timeout feature on, unused | rewrite | "(+ trace; timeout/body-limit not in v1)" |
| EA:145 validation via garde | no garde in Cargo.toml; first-party validators in admin_validate.rs | rewrite | "first-party validators — garde intent, zero deps" |
| EA:108 ≤5 direct deps | Cargo.toml carries 24 | rewrite | superseded by AGENTS.md rule 8 grouping |
| EA:285-288 sessions/audit sketches | real store is tower-sessions table + session_owners (0003); audit_log has a `detail` column | rewrite | match the actual schema |
| EA:5 Status "Draft — for owner review" | AGENTS.md enforces it as adopted authority; A1-A10 shipped | rewrite | "Adopted — A1-A10 implemented; Rev 2 deltas in docs/DECISIONS.md" |
| RUNBOOK-key-rotation.md:25-28 overlap ≥25 min (5 min token TTL + …) | the max TTL in play is the 15-min m2m cap (src/oidc/token.rs:69), not the 5-min ID TTL (`:9`) | rewrite | "≥35 minutes (15 min m2m TTL + 15 min cache + margin)" |
| RUNBOOK-account-deletion.md:69-71 daily `autq retention sweep` systemd timer | binary is Serve\|Keygen only; sweep is the in-process hourly sweeper (routes/mod.rs:99-115) | rewrite | "hourly in-process sweeper; tombstones age out only while the service runs" (ties to L14) |
| STAGING.md:4 "its own D1→SQLite database" | Workers D1 superseded | rewrite | "its own SQLite database" |
| README.md:94-96 "clients table populated directly until A4" | A4 shipped; admin client routes live | delete | point to the admin API + AUTQ_ADMIN_TOKEN_FILE |
| AGENTS.md:25 rule 3 "no println!" unqualified | main.rs:42-44 documents a CLI exemption; keygen/smoke print | rewrite | "no println! in lib/route code; pre-subscriber CLI exempt" |
| AGENTS.md:40-44 rule 8 dep groups | base64, getrandom/sysrng, reqwest, time, thiserror, serde_json sit outside any named group | rewrite | extend the grouping so "new dep needs justification" has a diffable baseline |
| EA route/decision registry missing | D5/D8/D11/D12/D14/D16/D19 cited across five docs, recorded only in code comments | rewrite (St8) | add docs/DECISIONS.md (D1-D19 with status); patch EA §4.3 |
| CI runs fmt/clippy/test on all branches (.github/workflows/ci.yml:20-27) | verified | keep | — |
| EA TTLs, discovery, PKCE-S256, exact-redirect claims; STAGING gates; DEPLOY restore drill (2026-11-14); Cargo sysrng comment | all verified against code/lockfile at HEAD | keep | — |

## Verification

```
V1 | formal | src/store/codes.rs:86-93 + src/store/deletions.rs:43-130
   | at most one token minted per code; a purge leaves no live session/code/grant — under any interleaving
   | broken variant: two racing exchanges both observe consumed=0 (or expiry lapses between snapshot and commit);
     a purge transaction interleaves with a concurrent exchange
   | cost: small model-check spec over two machines, rerun per protocol change; cheap sibling first: L3's tokio::join test
```

`verify-skill` is no: the surface is scripted end to end (in-process router tests on
real SQLite, mock Google IdP, smoke suite, CI gates). `formal` is yes on four counts:
protocol interleavings exist; the properties must hold in every order; tests sample
orderings rather than covering them; the failure class is impersonation.

## Issues

| ID | title | entry phase | route |
|----|-------|-------------|-------|
| I1 | M1: atomic code verdict + concurrency test (L1, L2, L3) | 4 | implement |
| I2 | require `iat` in private_key_jwt assertions (L4) | 3 | implement |
| I3 | M3: grant fail-closed + CHECK (L5) | 4 | implement |
| I4 | M2: session tuple + hard owner bind + logout subject (L6, L7, L8) | 4 | implement |
| I5 | redirect `server_error` post-validation (L9) | 3 | implement |
| I6 | split secrets.rs + envfile.rs out of config.rs (L10) | 3 | defer |
| I7 | move `process_callback` into src/google.rs (L11) | 3 | defer |
| I8 | scope AGENTS rule 7 to src/; split oidc_core (L12) | 3 | implement (docs) + defer (split) |
| I9 | hang the ratelimit deny-audit gate off Limiters (L13) | 3 | defer |
| I10 | document sweep/uptime coupling; consider `autq sweep` (L14) | 3 | implement (docs) |
| I11 | drop the unused timeout feature or add the layer (L15) | 3 | implement |
| I12 | comment-correction batch (L16-L20) | 3/5 | implement |
| I13 | own the `plain`-rejection claim with a test (L21) | 5 | implement |
| I14 | EA patch + docs/DECISIONS.md registry (doc table + St8) | 5 | implement |

Positive findings worth keeping: route-table↔test coverage drift is zero; the purge
cascade is transactional and deletes session blobs; session ids rotate at login; PKCE
S256 is enforced at /authorize; the `session.id()`-after-`cycle_id()` hazard was
already known and half-mitigated (google.rs:302-310).
