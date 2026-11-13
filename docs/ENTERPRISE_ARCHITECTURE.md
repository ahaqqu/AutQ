# AutQ — Enterprise Architecture: one identity service for ahaqqu.com

| | |
|---|---|
| Status | Draft — **Rev 2**, for owner review |
| Revision | **Rev 2** is an independent architecture-review pass. It corrects one false premise (§6.1), replaces the rejected-seam design, fixes the risk model in §4.3, and adds the missing threat model, non-goals, and capacity envelope (§4.10–4.12). Every delta with its rationale is listed in **Appendix C**. |
| Supersedes | The **tech stack** of ahaqqu/AutQ#1 and T1–T7 (#2–#8). Supersedes **nothing else** — the identity intent is kept and re-derived below. |
| Consistency | ahaqqu/DokumenQ `docs/DESIGN.md` (§2.2 trust model, §5 security invariants, §9 resolved decisions); ahaqqu/vps host patterns |
| Scope | Design only. No implementation lives in this document. |
| Written | 2026-11-04 |
| Revised | 2026-11-05 — **Rev 2** independent review pass; every delta in Appendix C |

AutQ becomes the single **authentication front door** for every product on ahaqqu.com,
written in **Rust**. Authorization deliberately stays app-local (§4.1) — the original
phrasing ("authentication and authorization service") contradicted §4.1 and, more
importantly, overstated the payoff: v1 deduplicates **two of the five** credential regimes
in §2, not all of them. The scope section is now honest about that.

The migration timing decision is already made:
**"later + prepare"** — this document defines what each app builds *now* (seams),
what changes *at cutover*, and the go/no-go checklist that would justify accelerating.

---

## 0. Recommendation in brief

1. **AutQ is a standalone Rust service on the VPS** (`autq.ahaqqu.com`, DNS-only), the
   DokumenQ pattern: one binary, systemd unit, nginx + certbot TLS, secrets as root-owned
   0600 files deployed by ahaqqu/vps automation. Cloudflare Workers is rejected.
2. **Stack**: `axum` + `tokio` + `sqlx` (SQLite, WAL) + `jsonwebtoken` (RS256) +
   `openidconnect` (Google upstream, client side) + `tower-sessions` + `tracing` (JSON) +
   `governor` (rate limits). A **minimal first-party OIDC core**: discovery, JWKS,
   `/authorize`, `/token` (authorization_code + PKCE, client_credentials), logout. **Rev 2:
   `/userinfo` is not in v1** — interactive clients receive an ID token and nothing else
   (§4.3, §4.4).
3. **SSO** works by redirects through AutQ, whose session cookie is **host-only**
   (`autq.ahaqqu.com`) — no `Domain=.ahaqqu.com` shared cookie. Apps keep local sessions;
   AutQ is consulted only at login. A downed AutQ blocks new logins, nothing else.
4. **Authorization split**: "AutQ authenticates, apps authorize" — the identity-side mirror
   of DokumenQ's "apps authorize, service serves". Households stay a RumaQ domain concept;
   AutQ issues opaque `sub` + profile claims. RumaQ's frozen `auth.ts` is never touched,
   before or at cutover, because RumaQ keeps issuing its own `rumaq_session` JWT from the
   AutQ code exchange — only the login front-door swaps.
5. **m2m**: OAuth2 `client_credentials` issues short-TTL, audience-scoped RS256 tokens that
   replace shared bearer secrets (`HAQITA_INGEST_SECRET`) at cutover. JWKS `kid` rotation
   generalizes the existing `*_NEXT` rotation pattern.
6. **Now (prep)**: per-app seams only — an `autq_sub` column in RumaQ, a JWKS/RS256 verify
   module, a config-driven ingest-verifier port, pipeline token-provider trait, tickets.
   **Cutover** is a later, separately-gated event (§8 go/no-go).

---

## 1. Evidence base

This design was written after reading (not assuming):

- **AutQ**: README (placeholder), GitHub issues #1 (full spec) and T1–T7 (#2–#8), repo state
  (2 commits: LICENSE + README — no code exists yet, which is why a stack replacement is cheap).
- **RumaQ**: `AGENTS.md`, `docs/ARCHITECTURE.md`, `backend/src/auth.ts` (**re-read in Rev 2 —
  Rev 1 wrongly recorded this file as byte-frozen; it is freely editable and now carries
  `session_epoch` revocation**), `backend/src/types.ts`, migrations (`users.google_id`, and
  `0024_session_epoch.sql`), the ingest secret check in `backend/src/apps/api.ts`, and the
  plugin-architecture design PR ahaqqu/RumaQ#401
  (core + ports + adapters).
- **DokumenQ**: `docs/DESIGN.md` (trust model §2.2, security invariants §5, resolved
  decisions §9, deployment §7).
- **vps**: `README.md`, `docs/RESOURCES.md`, `docs/ACCESS.md`, `docs/DEPLOY.md`,
  `docs/APPLIER.md`, `rumaq/README.md`.
- **Other apps**: BayiQ, KajianQ, TepuQ, gunbatte, homepage, haqita, MemoriQ READMEs and
  repo listings; ahaqqu repo inventory.

---

## 2. Product inventory and current auth posture

Everything that answers to `ahaqqu.com` or consumes its services, with the auth posture
found in evidence:

| Product | Where it runs | Current authn | Current authz | External credentials in play |
|---|---|---|---|---|
| **RumaQ** (rumaq.ahaqqu.com) | Cloudflare Worker + D1 + R2 | In-app Google OAuth (code + PKCE) **and** optional email/password (`EMAIL_AUTH_ENABLED`, PBKDF2-SHA256); issues its own HS256 session JWT in the `rumaq_session` cookie (`WORKER_JWT_SECRET`) | App-local: `users.is_admin` flag; household membership + active-household resolution (`ACTIVE_HOUSEHOLD_SQL` in frozen `auth.ts`); owner/last-owner rules | `GOOGLE_CLIENT_ID/SECRET`, `WORKER_JWT_SECRET`, `WORKER_ENCRYPTION_KEY` (AI keys), `HAQITA_INGEST_SECRET` (+ `_NEXT` rotation successor) |
| **RumaQ-pipeline** (private; scraper on VPS) | VPS systemd oneshot + agent | Shared bearer secret `HAQITA_INGEST_SECRET` on `POST /api/internal/*` | RumaQ-side: endpoint-scoped internal surface only | Ingest secret in `/etc/rumaq/scraper.env` (root-only 0600) |
| **KajianQ** (kajianq.ahaqqu.com) | VPS: Bun API + Postgres 17 + PWA | **Anonymous-first** chat sessions (server-side, erasable); admin credential for `/api/admin*` (`admin-auth.ts`, `admin-login.ts`) | App-local admin session | Admin credential in `/etc/kajianq/api.env` |
| **BayiQ** (Cloudflare Worker + D1) | Cloudflare | **None yet** — named in AutQ#1 as the first relying party; local-first CRDT store | n/a | none |
| **TepuQ** (tepuq.ahaqqu.com) | Cloudflare Pages | None (toddler browser games) | n/a | none |
| **gunbatte** (gunbatte / play.gunbatte.ahaqqu.com) | VPS systemd game server + static site | None found (local ladder.db/replays, per-IP ceilings) | n/a | none |
| **homepage** (ahaqqu.com) | VPS static | None | n/a | none |
| **haqita / haqita-server** | Local pipeline + Cloudflare Pages publish | None for the price UI | n/a | Legacy namesake of `HAQITA_INGEST_SECRET` |
| **DokumenQ** (dokumenq.ahaqqu.com, **planned**, Rust) | VPS systemd + nginx | **App-tokens** (`app_id` + 256-bit secret, SHA-256-hashed at rest) on `/v1/authorize`; HMAC-SHA256 short-TTL signed URLs on byte endpoints | "Apps authorize, DokumenQ serves" — subjects opaque; per-app quotas; cross-app access is 404 | Node signing secret + admin token as 0600 files |
| **MemoriQ** (self-hosted Immich) | Own hardware, **not** ahaqqu.com | Immich's own accounts | Immich-local | Out of scope here |
| **AutQ** (planned) | — this document | — | — | — |

Posture summary: **four distinct credential regimes** already exist (in-app OAuth+JWT
sessions, a shared m2m bearer, app-tokens + signed URLs, anonymous+admin credential), and
one greenfield app (BayiQ) is about to add a fifth. That duplication — not scale — is the
problem AutQ exists to solve.

**How much of it v1 actually removes (Rev 2).** The post-cutover regime count is five, not
one. AutQ adds a regime and retires none outright:

| Regime | After v1 cutover |
|---|---|
| AutQ RS256/JWKS (ID tokens + m2m access tokens) | **new** |
| RumaQ HS256 `rumaq_session` (app-local session) | kept by design (§6.1) |
| DokumenQ app-token + HMAC signed URLs | kept (§4.6) |
| KajianQ admin credential | kept (P3 at most) |
| Google upstream (now AutQ's client) | relocated, not removed |

So the honest claim is: AutQ removes **RumaQ's duplicate Google integration** and **the
`HAQITA_INGEST_SECRET` shared bearer**, centralizes the Google credential, and gives the
fleet one place to register a client and one audit trail. That is real value, but it is a
*front-door consolidation*, not a reduction to a single regime — and the cost/benefit in
§8 is the right place to weigh it, with the effort estimate Rev 2 adds there.

---

## 3. What the original AutQ spec got right, and what is stack-obsolete

AutQ#1 (and T1–T7) were written against a Hono + Better Auth + Cloudflare D1/Workers stack.
The owner has decided AutQ is **Rust**. Verdict per concern:

| Concern in AutQ#1 / T1–T7 | Verdict | Where it lands here |
|---|---|---|
| Central IdP for the *-Q family; Google sign-in in exactly one place | **Keep** (the founding intent) | §4.1, §4.3 |
| OIDC provider: authorization, token, userinfo, JWKS, discovery endpoints | **Keep**, except `userinfo` — **dropped in v1** (Rev 2) | §4.3–4.4 |
| Trusted first-party clients, `skipConsent`, PKCE required, scopes `openid email profile` | **Keep** verbatim | §4.6 |
| RS256 ID tokens, JWKS with `kid`, rotation runbook (not automated) | **Keep** | §4.4 |
| SSO: AutQ sets a session cookie **on its own domain**; relying parties redirect through AutQ; app-local sessions persist while AutQ is down | **Keep** — this already rules out a domain-wide cookie | §4.5 |
| Identity ownership: hybrid — AutQ canonical, apps cache a projection | **Keep** | §4.6 |
| Availability: reliable-not-redundant; staging gate; fast rollback | **Keep**, re-anchored to systemd + `vps-deploy --rollback` | §5, §7 |
| Security: rate limits, CSP/secure headers, structured logs, input validation, account-deletion cascade (GDPR) | **Keep** | §4.9 |
| Bilingual (en/id) login UI, no hardcoded copy | **Keep** | §7 (A2) |
| `offline_access` / refresh tokens out of scope | **Keep** out of scope (v1) | §7 (A6 notes it) |
| Hono on Workers, D1, KV for JWKS cache, `kysely-d1`, `nodejs_compat`, `wrangler secret`, `wrangler.toml [env.staging]` | **Obsolete — replaced** | §4.2, §5, §7 (A7–A8) |
| Better Auth as the auth framework | **Obsolete — replaced** by a minimal first-party OIDC core + public Rust crates | §4.3 |
| "Files ≤ 300 lines, ≤ 5 direct deps" guardrail, Valibot boundary validation, Logger adapter, memory-D1 test seam, Schemathesis | **Keep the intent**, re-expressed in Rust (`garde`, `tracing`, `axum`-in-process tests; schema-fuzz is a staging concern, not v1) | §4.2, §7 |

One thing the old stack got *right for its time* and that we deliberately keep in spirit:
the relying party never trusts AutQ for anything except login — tokens are verified
locally from JWKS, never by calling AutQ per request.

---

## 4. Target architecture

### 4.1 Trust model — "AutQ authenticates, apps authorize"

DokumenQ fixed the service-side rule: *apps authorize, service serves*. AutQ is the
identity-side mirror:

- **AutQ** owns: canonical identity (one `sub` per person), the Google credential, the SSO
  session, client/service registration, token issuance, and **platform-level** entitlements
  only (e.g. "this person may use app X", "this service may call service Y").
- **Apps** own: everything domain-shaped — RumaQ households/roles, KajianQ admin surfaces,
  DokumenQ subjects. An app receives an ID token, maps the stable `sub` to its own user row,
  and makes every domain decision locally, exactly as it does with Google `sub` today.
- **Subjects are opaque across services.** DokumenQ never interprets RumaQ's subject values;
  AutQ never interprets RumaQ's households. No app reads another app's tables or env — the
  standing vps rule ("no app trusts another app… if two apps must talk, that is an HTTP API
  over loopback/network with its own auth").

### 4.2 Runtime and crate stack (specific)

| Concern | Crate (specific) | Why this one |
|---|---|---|
| HTTP layer | **`axum`** (+ `tower`, `tower-http`: trace, timeout, body limit) | The de-facto Rust async HTTP framework; tower middleware ecosystem matches the rate-limit/headers/timeout needs; `tower::ServiceExt::oneshot` gives in-process route tests (the old spec's `api.request` seam) |
| Async runtime | **`tokio`** (full) | axum's native runtime |
| Database | **`sqlx`** with **SQLite** (WAL mode), compile-time-checked queries, `sqlx::migrate` | Matches DokumenQ's one-binary/one-disk self-containment and the vps rule that AutQ must not share KajianQ's Postgres cluster; query profile is tiny (point lookups); upgrade path: all DB access behind an internal store trait so a Postgres move is a reimplementation, not a rewrite |
| JWT sign/verify | **`jsonwebtoken`** | Maintained standard; RS256 (and ES256) via `rsa`/`pkcs8`; JWKS JSON served with `serde_json` (the format is small and stable — no extra dependency warranted) |
| Google upstream (AutQ is *Google's* client) | **`openidconnect`** (built on `oauth2`) | Battle-tested client-side OIDC: discovery, code exchange, ID-token validation against Google's JWKS; removes bespoke crypto from the one leg that talks to an external IdP |
| SSO session | **`tower-sessions`** + SQLite store (or the same `sqlx` session table) | Public trusted session-management crate (project rule: use public trusted libraries for common logic like auth); server-side sessions → logout/revocation is a row delete, satisfying the "sign out ends the SSO session" story |
| Password hashing (only if a local account path is ever added) | **`argon2`** | RustCrypto standard; **v1 has no password login — Google only**, per AutQ#1 |
| Input validation | **`garde`** | The Valibot-at-every-boundary intent, Rust-side |
| Logging | **`tracing`** + `tracing-subscriber` (JSON) | Structured JSON via the Logger-adapter intent |
| Rate limiting | **`governor`** (in-process token bucket) | No Redis dependency; login/token endpoints per-IP + per-client; adequate at this scale (matches DokumenQ's per-app buckets) |
| HTTP client (Google only) | **`reqwest`** with rustls | Static-binary friendly (no OpenSSL), TLS via system roots |
| Config | **`clap`** + systemd `EnvironmentFile=` | Matches the vps env-file pattern (`/etc/autq/autq.env`, 0600). **Rev 2: `*_FILE` indirection is mandatory, not optional, and key material is not read from the environment at all** — see §4.9 item 16 |

Deliberately **not** used: any OIDC-provider framework crate (`oxide-auth` — maintenance is
spotty and its abstractions target generic OAuth2, not the narrow first-party profile we
need), Keycloak-class systems (multi-person ops, not one-person ops).

**Rev 2 addition — the build-vs-buy options that were missing.** The original comparison
jumped from `oxide-auth` straight to "write it ourselves", skipping the category that
actually fits a one-binary Rust service on a personal VPS:

| Option | Shape | Why it is not the recommendation | Why it still belongs here |
|---|---|---|---|
| **Rauthy** | Rust, single binary, embedded DB (Hiqlite) or Postgres, full OIDC | Multi-user/tenant oriented, larger surface than the 6 endpoints we need, opinionated user lifecycle we would fight | It is *exactly* the ops shape §5 argues for. If A1–A6 ever slips, this is the fallback — evaluate it before writing the OIDC core |
| **Kanidm** | Rust, identity platform, OIDC provider, heavier | Full IdM (LDAP, POSIX, SSH keys) — far more than needed | Same category; worth one hour of evaluation to confirm the rejection |
| **Ory Hydra** | Go, hardened OAuth2/OIDC server | Needs a separate login/consent app — two services instead of one | The only mature option with a clean "narrow OIDC core" split |
| **Zitadel / Logto** | Go / Node | Postgres or Node runtime; the doc's stated aversion to a second runtime idiom applies | Representative of the non-Rust field; rejected on runtime, not capability |

The first two were absent in Rev 1, which made "implement a minimal first-party OIDC core"
look like the only option in the self-hosted space. It is not — it is the option with the
best fit *if* the 6-endpoint surface is genuinely all that is ever needed. An explicit
evaluation (one afternoon) is now part of A1 in §7.1.

**Rev 2 addition — the "no IdP" option.** The largest security payoff in this document is
§4.7 (deleting a shared human-managed bearer secret), not human SSO. That payoff is
available *without* AutQ: the pipeline holds an Ed25519 private key and mints short-TTL
`aud`-scoped assertions; RumaQ verifies with a public key. ~30 lines per side, per-service
identity for audit, revocation-by-expiry. It loses the central kill switch and the central
audit log — both real, neither worth an IdP. See §4.7 for the comparison; this option is
what makes the §8 cost/benefit a genuine question rather than a formality.

### 4.3 OIDC provider approach: minimal first-party core (recommendation)

**Recommendation: implement a minimal first-party OIDC core on axum** (5 endpoints after
Rev 2 drops `/userinfo`, plus discovery and JWKS), using `jsonwebtoken` for signing and
`openidconnect` only for the Google leg.

Endpoint surface (all of it; nothing else in v1):

| Endpoint | Notes |
|---|---|
| `GET /.well-known/openid-configuration` | Discovery; advertises scopes `openid email profile`, `response_types=code`, `grant_types=authorization_code,client_credentials`, `id_token_signing_alg_values_supported`. **Rev 2: does not advertise `userinfo_endpoint`** — there is no v1 access token for interactive clients (§4.4) |
| `GET /.well-known/jwks.json` | Public signing keys with `kid`; `ETag` + `Cache-Control` (see §4.4 JWKS hardening) |
| `GET /authorize` | Authorization-code flow, PKCE **required** for all clients; `nonce` **required**; `state` echoed and bound to the session; redirect URI **exact match**; unauthenticated → 302 to the login UI; already-authenticated → immediate 302 back (the SSO auto-complete from AutQ#1). **Rev 2: response includes RFC 9207 `iss`** — during the RumaQ overlap window that RP legitimately talks to two IdPs (Google and AutQ), which is exactly the mix-up configuration `iss` exists to disambiguate |
| `POST /token` | `authorization_code` (+PKCE verify, single-use enforced transactionally — §4.9 item 13) and `client_credentials` (service clients only). **Interactive clients receive `id_token` only; service clients receive `access_token` only** (§4.4) |
| ~~`GET /userinfo`~~ | **Dropped in v1.** It requires an access token, an access token requires a lifetime, and `offline_access`/refresh is out of scope — so the endpoint would be dead within 5 minutes or would force a refresh design v1 does not have. Every claim an RP needs (`sub`, `email`, `email_verified`, `name`, `picture`) is already in the ID token. Re-add only alongside refresh tokens |
| `POST /logout` (+ RP-initiated `id_token_hint`/`post_logout_redirect_uri`) | Ends the AutQ session. **Rev 2: POST, not GET** — `id_token_hint` is a JWT and must not land in nginx access logs or `Referer`; and a GET logout is CSRF-triggerable. Exact-match `post_logout_redirect_uri`. The "sign out everywhere" story is corrected in §4.5 |

Rejected alternatives, with reasons:

1. **`oxide-auth`** (OAuth2 server toolkit): the only real Rust library option, but
   maintenance is intermittent, axum integration lags, and it implements generic OAuth2
   mechanics we would fight — our profile is *narrower* than what it builds (no consent,
   no dynamic registration, 3–5 known clients).
2. **Better Auth / Node IdP in front of a Rust app**: two runtimes for one job; contradicts
   the Rust decision and the one-binary ops model.
3. **Full OIDC certification scope**: not needed for 3–5 first-party clients; the minimal
   core is small enough to audit line-by-line (the honest security argument for first-party
   code at this scale).

**Why first-party is *defensible* here — and why the Rev 1 argument was wrong.** Rev 1
argued: "the crypto lives in `jsonwebtoken`/`ring` (not ours)… the risk profile is closer to
DokumenQ's signed-URL MAC than to a public multi-tenant IdP." That is the wrong axis. A
signed-URL MAC has one verifier, one format, no browser, no redirects, and no state
machine. An OIDC provider's risk lives almost entirely in *protocol state*, which
`jsonwebtoken` does not protect:

- redirect-URI matching and open-redirect parsing
- `state`/`nonce` binding and replay
- authorization-code replay and single-use races
- PKCE downgrade / `plain` acceptance
- token substitution and audience confusion
- mix-up across two IdPs during the overlap window
- session fixation across the login bounce

Borrowing the crypto argument to dismiss the protocol argument is how hand-rolled IdPs
ship with a replayed code and a `nonce`-less ID token. The honest case for first-party here
is narrower and still good: **the client set is closed (3–5 first-party RPs), the surface
is 5 endpoints, consent and dynamic registration do not exist, and the whole thing fits in
a reviewable diff.** That case survives scrutiny; "the crypto is borrowed" does not.

**Therefore the acceptance criterion changes (A8 in §7.1):** before AutQ is allowed to
serve a real user, it must pass an **OIDC conformance subset** — either the OpenID
Foundation suite (authorization-code + PKCE profile) or a documented scripted test matrix
covering: exact redirect matching, `state` mismatch rejection, `nonce` mismatch rejection,
code replay rejection, PKCE `plain` rejection, wrong-`aud` rejection, expired-code
rejection, and RFC 9207 `iss` echo. "Auditable by reading" is not a test.

### 4.4 Token issuance — JWT + JWKS + rotation

- **ID tokens**: `iss=https://autq.ahaqqu.com`, `aud=<client_id>`, `sub` (stable, never
  reissued, ULID), `email`, `email_verified`, `name`, `picture`, **`nonce` (echoed, Rev 2)**,
  `iat`/`exp` (TTL 5 min), `auth_time`. No household, no app-domain roles in v1 tokens
  (§4.6). No `at_hash`/`c_hash` is needed **because no access token is issued to
  interactive clients** — the ID token is the whole artifact and the RP mints its own local
  session from it (§4.5, §6.1).
- **Access tokens** (client_credentials, service clients **only**): RS256 JWT,
  `aud=<target-service>` (e.g. `aud=rumaq-api`), `sub=<service_id>`, `scope` claims, TTL
  ≤ 15 min. The caller caches until near-expiry; a nightly pipeline fetches one token per
  publish run. Audience and scope are enforced **by the resource server**, not merely
  asserted by AutQ.
- **Signature verification rules, pinned on both sides (Rev 2):** the `alg` is fixed
  per key and checked against the key's registered algorithm — `none` and algorithm
  substitution are rejected; claims are validated with a small `leeway` (60 s) for clock
  skew, not with a permissive window; `iss` is compared as an exact string against the
  configured issuer, never derived from the token or from a `jku`/`x5u` header.
- **JWKS**: `kid` on every key; the document serves current + overlapping keys, with
  `ETag` and `Cache-Control` so RPs can revalidate cheaply.
- **JWKS hardening — Rev 2 (this was an unauthenticated DoS path):** "re-fetch on unknown
  `kid`" means anyone can force a cache-bypassing fetch to AutQ (and burn Workers
  subrequest quota on every RP) by sending random `kid` values. Required: an RP-side
  **negative cache** for unknown `kid` plus a refetch rate limit, and an AutQ-side rate
  limit on `/.well-known/jwks.json`. Without this, the JWKS endpoint is an
  unauthenticated amplification vector against the identity service.
- **Rotation runbook** (operational, not automated — as AutQ#1 decided): generate new key
  (new `kid`), deploy both keys → wait ≥ max token TTL + JWKS cache TTL → remove old key.
  This is the generalization of RumaQ's existing `HAQITA_INGEST_SECRET_NEXT` pattern:
  same two-step "accept successor, then promote" discipline, now keyed by `kid` and
  measured in minutes instead of deploy cycles.
- **Environment separation (Rev 2):** staging and production never share signing keys,
  the `oidc_keys` table, the SQLite database, or the Google client. Shared key material
  would let a staging compromise forge production tokens; the issuer differs, but that is
  only a defence if every RP pins `iss` exactly (it does, above).
- **Relying-party verification is local**: apps fetch JWKS (fetch-on-miss with the negative
  cache above, cache ≥ 15 min, revalidate by `ETag`) and verify offline. AutQ is never in
  the request path of an authenticated API call.

### 4.5 SSO session strategy — cookie domain

- AutQ sets **one** session cookie: **`__Host-autq_session`** (Rev 2 — the `__Host-`
  prefix makes the browser *enforce* host-only, `Secure`, and `Path=/`, so the §4.5 decision
  becomes a property of the name rather than a config line someone can later change),
  `HttpOnly`, `SameSite=Lax`, server-side session row in SQLite (revocable), sliding
  refresh **with an absolute lifetime cap (Rev 2)** — sliding-only refresh means a session
  never expires for an active user, which is not what "revocable" is supposed to mean.
  The session identifier is **rotated at login** to close session fixation.
- **No `Domain=.ahaqqu.com` cookie.** SSO across subdomains works by **redirects**: app →
  `GET /authorize` → AutQ sees its own cookie → immediate redirect back with a code. This
  is exactly the flow AutQ#1 describes ("AutQ sets a session cookie on its own domain"),
  and it is strictly safer than a shared domain cookie: a compromise of any one subdomain
  (today: homepage, kajianq, gunbatte, tepuq, rumaq, dokumenq…) can never read the SSO
  session.
- **Corrected in Rev 2 — "sign out everywhere" is not what this design delivers.** Rev 1
  claimed that deleting one session row *is* "sign out everywhere". It is not. It ends the
  **AutQ** session; every relying party's local session survives independently, because
  §6.1 deliberately keeps `rumaq_session` and its own 30-day-ish lifetime. RumaQ in fact
  already has a revocation primitive AutQ neither owns nor knows about (`session_epoch`,
  bumped on logout). So the accurate statement is: **logout is per-app; AutQ logout ends
  SSO for *new* logins and nothing else** — unless a propagation channel is chosen:
  (a) OIDC Back-Channel Logout (an app endpoint AutQ POSTs a signed logout token to), or
  (b) a per-subject `logout_epoch` counter that apps read from their own projection and
  compare, in the style RumaQ already uses. This is an **open decision (§9.10)**, and v1
  may legitimately answer "per-app logout only" — but the document must stop claiming
  otherwise, because a stale revocation claim is the kind of thing that gets believed
  during an incident.
- `SameSite=Lax` is sufficient: the OIDC dance is top-level GET navigations; only the
  `POST /token` backchannel is cross-origin, and that is server-to-server. **Rev 2: a GET
  `/authorize` that auto-completes from a cookie means login-CSRF is possible in
  principle** — the RP must bind `state` to *its own* session, not to AutQ's, or an
  attacker can complete a login into the wrong browser session.
- Availability story (unchanged from AutQ#1, quantified in Rev 2): AutQ down ⇒ **new
  logins and new SSO sessions** fail with a clear error; every app's existing local
  session keeps working, because verification is local. Note the honest arithmetic: the
  login path goes from `Google + Cloudflare` to `Google + Cloudflare + single VPS`, so net
  login availability **decreases**. A single box with `Restart=on-failure` and manual
  rollback is realistically 99.5–99.9%; §4.12 sets the target and §8 weighs it.

### 4.6 Authorization model — app-scoped identities, and the household mapping

- **Client registry** (`clients` table): first-party relying parties (`bayiq`, `rumaq`,
  `kajianq-admin`, …) with redirect URIs, `skip_consent=true`, PKCE-required; and **service
  clients** (non-interactive: `rumaq-pipeline`, future services) with `client_credentials`
  grants and allowed `aud` targets. Registration is an admin operation (sealed admin path,
  loopback-restricted like DokumenQ's `/v1/internal/admin/*`).
- **Users** (`users` table): `sub` (ULID, immutable), Google-linked identity fields,
  `created_at`…; **app projections**: apps keep their own user rows keyed by the AutQ `sub`
  (RumaQ: `users.autq_sub`, §6). AutQ stores the canonical identity; apps cache a
  projection — the hybrid ownership AutQ#1 already decided.
- **Join key at cutover (Rev 2):** stamp `autq_sub` by matching **`google_subject`**, not
  email. RumaQ already keys on `users.google_id` via `ON CONFLICT(google_id)`, and Google's
  `subject` is a stable identifier for the Google account (not a per-client pairwise
  value), so the existing `google_id` column is the correct join key at cutover. Email is
  not an identifier: it can be reassigned (Workspace domain recycling being the realistic
  case), and an email match therefore converts a legitimate identity change into an
  account-takeover primitive. Email is used only for a one-off, logged backfill where no
  `google_id` exists, and never in the steady-state upsert.
- **`sub` lifecycle against deletion (Rev 2 — resolves an inconsistency):** `sub` is
  immutable and never reissued, while §4.9 item 8 purges the canonical identity. Those two
  rules need a third to compose: deletion tombstones the `google_subject → sub` mapping for
  a retention window, and a returning account is issued a **new** `sub` — never the old one,
  which would silently resurrect app projections and the domain data hanging off them.
  Apps receive the deletion contract (§4.9 item 8) and purge projections keyed by the
  retired `sub`.
- **Entitlements, coarse only** (`app_grants`: `subject × client_id × status`): "this
  person may use this app" (and later, a platform-admin flag). v1 keeps even this minimal —
  every *-Q app is open to anyone who signs in; the row exists so a kill-switch per app is
  possible without code deploys.
- **RumaQ household mapping**: households are **never** modeled in AutQ. On login, RumaQ
  upserts its local user row (`sub` → `users.autq_sub`), and the existing household
  machinery (membership, `user_settings.active_household_id`, `ACTIVE_HOUSEHOLD_SQL`,
  owner/last-owner rules, invite codes, `is_admin`) continues to decide everything
  domain-shaped. If RumaQ later wants admin-at-login, AutQ can carry an app-scoped claim —
  but the default (and open question §9.6) is that `is_admin` stays RumaQ-local: it is read
  per-request from D1 today, needs no redeploy, and removing it would delete an existing
  audit-friendly runbook.
- **KajianQ**: anonymous chat sessions are untouched. Only its *admin* surface could adopt
  AutQ (operator SSO), as an optional P3 (§6, §7).
- **DokumenQ**: keeps its own app-token model. Its `app_id` + secret are *its* credentials
  for *its* callers; AutQ does not replace them in v1. The consistent future option
  (documented, not built): DokumenQ accepts AutQ-issued service tokens as an *additional*
  app-token verification path, so both planes share one revocation story. DokumenQ's signed
  URLs and "apps authorize, service serves" division are unchanged by AutQ.

### 4.7 Service-to-service credentials (m2m) — replacing shared bearer secrets

Today's shape: RumaQ-pipeline holds `HAQITA_INGEST_SECRET` (a 256-bit static bearer) and
posts to `POST /api/internal/*`; rotation is the `_NEXT` two-secret window.

Target shape (at cutover):

1. AutQ registers `rumaq-pipeline` as a **service client** with an allowed audience
   `rumaq-api` and scope `ingest:prices` (plus `ingest:reports`, `queue:commands` to match
   the internal surface).
2. The pipeline obtains a token via `POST /token` (`grant_type=client_credentials`,
   **`private_key_jwt` client authentication preferred — Rev 2**; `client_secret_basic`
   only as the fallback). A shared client secret is a *rotated* version of the secret this
   design exists to delete, so the default should be asymmetric client auth: the pipeline
   holds a private key, AutQ stores the matching public JWK, and nothing secret sits in
   `/etc/rumaq/scraper.env` beyond a key-file path. Cached ≤ 15 min.
3. RumaQ's `/api/internal/*` verifies the token **locally**: signature against AutQ JWKS +
   `iss` + `aud` + `scope`. No AutQ call per request.
4. Rotation = JWKS `kid` rotation (§4.4) + client secret rotation in
   `/etc/rumaq/scraper.env` (the file the vps applier already owns). Revocation = disable
   the client row; tokens die within TTL (≤ 15 min) — a property static secrets lack.

This removes the last shared *human-managed* secret between two services, gives every
service-to-service call an identity (`sub=rumaq-pipeline`) for auditing, and generalizes to
the next consumers (DokumenQ app→service calls, future apps) without new secret plumbing.
The static bearer remains fully functional until cutover — nothing in the pipeline changes
before then (§6).

#### 4.7.1 The option §4.7 must beat (Rev 2)

Because the *entire* security payoff of this section is "no shared human-managed bearer",
it is worth stating that this payoff does not require AutQ:

| | AutQ `client_credentials` | Per-service Ed25519 assertion (no IdP) |
|---|---|---|
| Shared secret at rest | none (private_key_jwt) | none (private key file) |
| Per-service identity for audit | yes (`sub`) | yes (issuer = service id) |
| Audience/scope scoping | yes, centrally registered | yes, in the claims + verifier config |
| Revocation | disable client row, dies ≤ 15 min | **not central** — rotate the public key |
| Central audit log | yes | **no** |
| New service to build/operate | yes (§7 A1–A10) | **no** (~30 lines per side) |
| Rotation story | JWKS `kid` overlap | key-file swap + overlap window |

For **one or two** service pairs, the right-hand column wins decisively. AutQ's m2m plane
becomes the better answer around the third or fourth consumer, or when a central audit
trail of machine calls is itself a requirement. This is why §8 asks for a cost estimate
rather than assuming the m2m work must ride on AutQ — and why a two-service fleet should
seriously consider doing §4.7's *goal* without §4.7's *vehicle*.

### 4.8 Data model sketch (SQLite, WAL)

```
users(id PK, sub UNIQUE, google_subject, email, email_verified, name, picture, created_at, updated_at)
clients(id PK, client_id UNIQUE, kind 'rp'|'service', redirect_uris JSON, post_logout_uri,
        scopes JSON, audiences JSON, skip_consent, pkce_required,
        secret_hash, public_jwk JSON,                    -- Rev 2: public_jwk for private_key_jwt
        created_at, revoked_at)
app_grants(subject, client_id, status, created_at, PRIMARY KEY(subject, client_id))
sessions(id PK, user_id, created_at, expires_at, last_seen_at,
        absolute_expires_at)                             -- Rev 2: absolute cap (§4.5)
auth_codes(code_hash PK, client_id, redirect_uri, pkce_challenge,
        subject, scope, nonce, expires_at, consumed)     -- Rev 2: nonce stored + echoed
oidc_keys(kid PK, alg, public_jwk JSON, not_before, not_after, retired_at)  -- private halves in 0600 key files
deleted_subjects(google_subject_hash PK, retired_sub, deleted_at)           -- Rev 2: tombstones (§4.6)
audit_log(id, ts, actor, action, client_id, subject_tag, ip, result)    -- append-only, rows outlive everything
schema_migrations(version, applied_at)
```

**Rev 2 storage invariants.** `auth_codes.consumed` is only a safe single-use marker if it
is flipped **transactionally** — `UPDATE auth_codes SET consumed = 1 WHERE code_hash = ?
AND consumed = 0` and then checking the affected row count, inside one transaction with the
token issuance. A read-then-write check is a code-replay race. Codes are stored hashed
(`code_hash`), never raw. `oidc_keys` holds public halves only; the private keys live in the
`/etc/autq/secrets/` 0600 files and are **not** in the database, so a database exfiltration
does not yield a token forge.

Secrets (signing keys, client secrets at creation, admin token) never enter any repo:
root-owned 0600 files under `/etc/autq/secrets/`, deployed by the vps applier — the
DokumenQ §5.9 discipline verbatim. Client secrets stored only as SHA-256 hashes (high-
entropy tokens, same justification as DokumenQ §2.3).

### 4.9 Security invariants (mirroring DokumenQ §5)

1. **Fail closed everywhere**: expired/consumed/unknown-`kid`/wrong-`aud`/wrong-redirect →
   reject + audit; no silent fallbacks.
2. **PKCE required** for every interactive client; `state` bound to session; redirect URIs
   exact-match (no prefixes).
3. **Rate limits**: `/authorize`, `/token`, login upstream per-IP and per-client
   (`governor`); 429 + `Retry-After` (RumaQ's established shape).
4. **Headers/CSP**: HSTS, `X-Content-Type-Options`, `frame-ancestors 'none'`; the login
   page's CSP locks `form-action`/redirects to Google + registered RP origins (the AutQ#1
   T6 intent).
5. **Audit log**: every login, token issuance, client change, failed validation — append-
   only, retained ≥ 1 year, `subject_tag` = truncated HMAC of `sub` (DokumenQ §2.4 pattern)
   so logs correlate without raw identifiers.
6. **TLS mandatory** via vps certbot automation; loopback-only listener behind nginx.
7. **Secrets discipline**: nothing secret in any repo or log; 0600 root-owned files only;
   synthetic fixtures in tests.
8. **Account deletion cascade** (GDPR story from AutQ#1): one AutQ admin/API op deletes the
   canonical identity + sessions + grants; apps receive a documented deletion-contract hook
   (v1: manual runbook per app; the cross-service contract AutQ#1 deferred stays deferred).
   **Rev 2 caveat:** this is *not* erasure while app projections remain. A runbook is a
   process, not a mechanism; if the fleet ever holds data a user can ask to delete, item 15
   applies.
9. **Structured JSON logs** via `tracing`; no ambient credential logging.

*Rev 2 additions — protocol and operations invariants. Items 1–9 were crypto-and-process
shaped; these close the protocol-state and secret-handling gaps that §4.3's risk model
missed.*

10. **Token binding**: `nonce` required on `/authorize` and echoed into the ID token;
    `state` echoed to the RP and bound to the *RP's* session; RFC 9207 `iss` present in the
    authorization response. Each RP validates `aud`, exact `iss`, and a single `alg`.
11. **JWKS is not an unauthenticated fetch amplifier**: negative cache for unknown `kid`,
    bounded refetch rate on the RP side, rate limit and `ETag`/`Cache-Control` on the AutQ
    side (§4.4).
12. **Session integrity**: `__Host-` cookie prefix, identifier rotated at login, sliding
    refresh bounded by an absolute lifetime cap (§4.5).
13. **Authorization codes are single-use transactionally** — consume-and-issue in one
    transaction with an affected-row-count check (§4.8). No read-then-write.
14. **Login CSRF closed at the RP**: because `/authorize` auto-completes from an AutQ
    cookie (a top-level GET), an RP that binds `state` to AutQ's session instead of its own
    accepts a login into the wrong browser session. The RP-side rule is a test case, not a
    convention.
15. **Deletion reaches projections**: when a `sub` is retired, apps must purge their
    projections keyed by it; AutQ tombstones the `google_subject` mapping so a returning
    account cannot be issued the old `sub` (§4.6). Until a push/back-channel exists, this
    is a tracked obligation with a runbook owner, not a closed loop.
16. **Secrets never live in the process environment**: `EnvironmentFile=` values are
    visible in `/proc/<pid>/environ` and via `systemctl show -p Environment`. `*_FILE`
    indirection is mandatory, and signing keys are delivered with systemd
    `LoadCredential=` / `LoadCredentialEncrypted=` rather than exported as `AUTQ_SIGNING_KEY`.

### 4.10 Threat model (Rev 2 — new)

Rev 1 referenced DokumenQ's trust model but never produced AutQ's own. For an identity
plane that is the single most valuable artifact in the document, so it is summarized here.
Severity assumes the v1 scope: one operator, ≤ a few dozen users, first-party clients only.

| # | Threat | Vector | Mitigation | Invariant |
|---|---|---|---|---|
| T1 | Code interception / replay | Stolen code replayed at `/token` | PKCE mandatory, code single-use transactionally, 60 s code TTL, code bound to `client_id` + exact `redirect_uri` | 2, 13 |
| T2 | Login CSRF / session swap | Attacker completes a login into a victim's browser | RP binds `state` to its own session; `nonce` required; `/authorize` auto-complete is GET-only and cookie-gated | 10, 14 |
| T3 | Mix-up during overlap | RumaQ accepts Google *and* AutQ codes simultaneously | RFC 9207 `iss` in the response; RP compares to the configured issuer | 10 |
| T4 | Token forgery via key theft | Private key or R2 backup exfiltration | Keys 0600, `LoadCredential=`, never in DB or repo; rotation runbook; `kid` overlap | 7, 16 |
| T5 | Token substitution / confusion | Token for aud A replayed at service B | Offline verify pins exact `iss`, `aud`, single `alg`; resource server enforces `aud`/`scope` | 10 |
| T6 | JWKS fetch amplification | Random `kid` forces unbounded refetch | Negative cache + refetch rate limit + `ETag` | 11 |
| T7 | Session theft | Cookie exfiltration from another subdomain | `__Host-` host-only cookie, `HttpOnly`, `Secure`; no domain cookie | 12 |
| T8 | Session fixation | Pre-set session ID survives login | Identifier rotation at login | 12 |
| T9 | Credential stuffing | `/token` client-secret guessing; upstream login abuse | Per-IP **and** per-client rate limits, 429 + `Retry-After`; `private_key_jwt` removes the guessable secret | 3 |
| T10 | Account impersonation at cutover | Email-matched upsert (`sub` follows the email) | Join on `google_subject`; email only for a logged backfill | §4.6 |
| T11 | Deleted-account resurrection | Returning Google account re-linked to old `sub` | Tombstone mapping; new `sub` on return; app purge obligation | 15 |
| T12 | Identity-data exfiltration at rest | SQLite file / backup theft | No private keys in DB; restic client-side encryption; `subject_tag` HMAC in logs | 7, 8 |
| T13 | Insider / box compromise | Root on the VPS | Out of scope for v1 (single-operator box) — stated, not hand-waved: root-on-box is equivalent to full identity compromise, which is why key material stays out of the DB and off R2 | — |
| T14 | Unverified upstream email | Google returns `email_verified=false` | Fail closed: no account creation, audit, clear error | 1 |

T13 is the honest limit of the design: there is no HSM and no second operator, so the
compromise boundary is the box. That is acceptable for a personal fleet and must be stated
rather than implied, because "fail closed everywhere" cannot protect against root.

### 4.11 Non-goals for v1 (Rev 2 — new)

Absent from Rev 1, and its absence is how scope creeps. Explicitly out:

- MFA / TOTP / WebAuthn; password login (Google only, §4.2)
- refresh tokens and `offline_access` (§4.3 — which is why `/userinfo` is dropped)
- dynamic client registration (RFC 7591), consent UI, `skipConsent` bypasses
- user self-service profile/deletion UI (admin/API op only, §4.9 item 8)
- SCIM / provisioning, device authorization grant, DPoP/mTLS sender-constrained tokens
- multi-tenancy, organisations, groups, roles beyond the coarse `app_grants` kill switch
- email delivery of any kind (no verification mail, no password reset)
- centralized authorization / policy engine — apps authorize (§4.1)

### 4.12 Capacity and service-level envelope (Rev 2 — new)

Rev 1 had no numbers, which makes "scalable" unfalsifiable and "reliable, not redundant"
an assertion. Proposed envelope (owner should confirm or correct; these are the parameters
the design is actually sized for):

| Dimension | v1 target | Headroom note |
|---|---|---|
| Human accounts | ≤ 100 | SQLite point lookups; `users` is trivially small |
| Logins / day | ≤ 500, peak ≤ 2/s | token bucket at these rates is noise |
| Sessions concurrently valid | ≤ 200 | one row each; TTL sweep daily |
| m2m token issuances | ≤ 1/node/hour | nightly pipeline + cache |
| `audit_log` growth | ≤ 1M rows/year (~200 MB) | retention ≥ 1 year, archive-and-vacuum yearly |
| Login latency (p95) | ≤ 400 ms excluding Google | one redirect + one DB read |
| New-login availability | 99.5% / month | single box, manual recovery — **this is the number §8 weighs** |
| RTO / RPO | RTO ≤ 1 h, RPO ≤ 24 h | matches nightly `sqlite3 .backup` + restic |

**Exit triggers (when this envelope is no longer the right architecture):** >10× the login
rate, a second operator/on-call, a regulated data category, or >2 m2m consumers. Only then
does horizontal scale matter, and only then do the four multi-instance blockers in §4.13
need solving.

### 4.13 Scaling limits, stated plainly (Rev 2 — new)

§4.2's store trait implies a Postgres swap unlocks scale. It does not, on its own. Four
things block a second instance, and only one of them is the database:

1. `governor` rate limiting is **per-process** — N instances multiply every limit by N.
2. SQLite is **single-writer** (fine at v1 volume; the acknowledged blocker).
3. Signing keys are **local files** — a second node needs distribution or a KMS.
4. `tower-sessions` + SQLite store is **node-local** — sessions would not be shared.

The v1 position is therefore: **scale up, never out**, and say so. That is a legitimate
choice at this size, and it is what the rest of the document already assumes.

---

## 5. Hosting recommendation: VPS systemd service (DokumenQ pattern)

**Recommendation: run AutQ on the VPS as a systemd service behind nginx**, at
`autq.ahaqqu.com` — the DokumenQ hosting decision applied to the identity plane. Workers
(`workers-rs`) is the explicit runner-up; the reasoning below is the permanent record of
why it lost.

| Criterion | VPS systemd (chosen) | Cloudflare Workers (rejected) |
|---|---|---|
| Consistency with the fresh stack decisions | Owner already standardized: Rust standalone services on the VPS (DokumenQ §9.1); AutQ is the same shape | A second platform idiom (workers-rs + D1 + KV) alongside the Rust-on-VPS one |
| Secrets model | Root-owned 0600 files via vps applier — the one secrets discipline the owner trusts | `wrangler secret` — a second, divergent path for the most sensitive secrets in the fleet |
| State | SQLite on disk + key files; rsync/restic-portable; matches DokumenQ's self-contained-root rule | D1 + KV + Worker secrets; identity data leaves the box the owner controls end-to-end |
| Ops model | `autq/` project dir in ahaqqu/vps: manifest, unit, nginx site, sudoers, `vps-deploy autq` + `--rollback`; the applier, doctor, and deploy contracts already exist | Another wrangler pipeline to build; deploy/rollback story would be new |
| Reliability | Single box — but the availability model (§4.5) already tolerates AutQ downtime; `Restart=on-failure`, doctor.sh, staging smoke gate (A8) are the levers AutQ#1 chose ("reliable not redundant", "deploy discipline is the reliability lever") | Edge-redundant by construction — but the blocking risk moves to D1/KV health and Workers platform limits (free-tier request budget now includes *all* logins) |
| Latency | Login flows only; sub-100ms Jakarta→VPS is irrelevant at this frequency | Best-case edge latency — irrelevant for a login |
| Failure blast radius | Independent of Cloudflare: an AutQ outage cannot be caused by a Workers/D1 incident, and vice versa | Identity and app hosting share one platform account and its limits/incidents |
| Cost | 2 vCPU/4 GB box, **but not "with headroom" — Rev 2 corrects this**: `docs/RESOURCES.md` records disk as scarce and §8 already lists disk pressure as a reason *not* to accelerate. AutQ is a small static binary + SQLite, so RAM/CPU are fine; disk and the yearly `audit_log` growth in §4.12 are the real constraint | Free-tier friendly — but free-tier request budget becomes an identity-availability constraint |

Trade-off stated honestly: the VPS becomes a harder dependency (it already is — KajianQ and
gunbatte are DNS-only on the same box). Mitigations are procedural and already chosen in
AutQ#1: staging smoke gate blocks promotion, `vps-deploy autq --rollback` is the fast
revert, apps' local sessions ride out downtime, and restic backups go off-box to R2
(DokumenQ §5.6 pattern; restore drill is an acceptance criterion).

Deployment specifics (to be encoded in vps PR, ticket A7):

- `autq/` top-level project dir (its own service — **not** inside `rumaq/`): `manifest`,
  `systemd/autq.service` (hardening: `NoNewPrivileges`, `ProtectSystem=strict`,
  `ProtectHome=true`, `PrivateTmp=true`, `ReadWritePaths=/srv/autq /var/lib/autq`,
  dedicated `autq` user, `MemoryMax` cap), nginx vhost, certbot **cert-only** lineage
  (the KajianQ pattern — template stays authoritative), sudoers fragment, `deploy.conf`,
  `env/autq.env.example` (names only, `CHANGE_ME`).
- **Signing keys via systemd credentials (Rev 2):** `LoadCredential=signing-key:/etc/autq/secrets/signing.pem`
  (or `LoadCredentialEncrypted=`), read from `$CREDENTIALS_DIRECTORY` at startup. This keeps
  key material out of the environment and out of `systemctl show` (§4.9 item 16).
- DNS row `autq.ahaqqu.com` A → box, **DNS-only** (grey cloud, KajianQ-consistent: in-app
  per-IP rate limiting stays meaningful and certbot stays simple). Open question §9.4 —
  Rev 2 records that the orange-cloud option is now viable *without* sacrificing real client
  IPs, via nginx `real_ip` trusting only Cloudflare ranges + `CF-Connecting-IP`.
- `/srv/autq` (code) + `/var/lib/autq` (SQLite state, preserved across swaps) +
  `/etc/autq` (0700, env + `secrets/` 0600).
- Backups: nightly `sqlite3 .backup` snapshot + key-file copy, restic client-side-encrypted
  to R2; **restore drill executed once** before MVP is done (DokumenQ §5.6 rule).
  **Rev 2: separate the two backup scopes.** Backing the signing key up next to the database
  means one compromised R2 credential + restic passphrase yields both identity data *and*
  forgery capability. Prefer backing up `users`/`clients`/`grants` (identity state) and
  **relying on the rotation runbook, not a backup, for key recovery** — a lost signing key is
  a forced rotation (§4.4), which is cheap; a stolen one is a fleet-wide compromise. If keys
  are backed up anyway, use a distinct restic password with offline escrow. The restic
  password itself needs an offline copy, or the backup is not a backup. RPO/RTO in §4.12.
- **Monitoring (Rev 2 — missing in Rev 1):** certbot expiry check (≥14 days warning), disk
  free-space alert, `/healthz` that actually touches the DB, and a **synthetic login probe**
  from staging that runs the real `/authorize` bounce against production hourly. A8's smoke
  gate is a deploy-time check; nothing in Rev 1 detected an identity outage between deploys.

---

## 6. Per-app migration strategy — build NOW vs change at cutover

The timing decision is made: **later + prepare**. Everything in "NOW" is behavior-preserving,
shippable independently, and valuable even if cutover never happens. **Rev 2:** "NOW" does not
edit a frozen file, because no frozen file exists (§6.1) — it does touch security-sensitive
code, so each such change is flag-gated with both-branch tests.

### 6.1 The RumaQ seam — corrected in Rev 2 (there is no frozen file)

**Rev 1 asserted that `backend/src/auth.ts` is "byte-frozen (ahaqqu/RumaQ AGENTS.md)" and that
"the migration seam must not require touching it, ever". That premise is false.** Verified
against the repo on 2026-11-05:

- No freeze rule for `auth.ts` exists in `AGENTS.md`, `CONTRIBUTING.md`, `docs/`, or the file
  header. The nearest rules in `AGENTS.md` are about host configuration (change it in
  `ahaqqu/vps`) and, in `docs/ARCHITECTURE.md`, about never editing an *applied migration* —
  neither mentions the auth module.
- The file is in fact actively edited: recent history includes `#419` (`session-epoch logout
  revocation + email-login 429`), `#392`, `#107`, `#102`, `#42`.
- It now contains **`session_epoch` revocation** — a feature Rev 1 never mentions. It reads
  `users.session_epoch` inside `ACTIVE_HOUSEHOLD_SQL` and rejects a session whose `epoch`
  claim does not match. The schema is at migration `0024`, not the `0001` Rev 1 cites.
- `propsAuthMiddleware` is imported by `apps/api.ts`, `apps/households.ts`, and
  `apps/documents.ts` — the "four domain apps" of Rev 1 predates `documents.ts`.

Every consequence Rev 1 drew from the freeze is therefore void: the "cannot touch it"
constraint, the forbidden-zone framing, and its workaround. **What is actually true** — and
what the seam really is:

- **The cutover plan was already sound, and it never needed `auth.ts` anyway.** The Google
  code exchange lives in `apps/auth.ts`; `auth.ts` exports `signJwt`/`verifyJwt`/`randomState`
  and the middleware. RumaQ's session JWT is HS256 minted by `signJwt` (hardcoded header) at
  the two login sites in `apps/auth.ts`; `propsAuthMiddleware` only ever *verifies that HS256
  cookie*. So swapping the upstream exchange changes the **provenance** of the login, not the
  session mechanism. Rev 1's plan was right for a wrong reason — and the wrong reason is what
  produced the next bullet.
- **Where the RS256 verifier belongs (Rev 2): the login callback path only.** A module that
  `apps/auth.ts` calls, verifying AutQ's ID token against the cached JWKS. It does **not**
  belong inside `propsAuthMiddleware`. Do not add a "if the token header says RS256, verify
  RS256" branch to the session middleware: (a) it is dead code, because that middleware only
  ever sees RumaQ's own HS256 session, and (b) choosing a verification algorithm from the
  token's own header is the classic JWT algorithm-confusion bug. One module, one algorithm,
  one caller.
- **`session_epoch` must survive cutover.** The real constraint is not "don't touch the file"
  but "every change here is a security change". Logout revocation works by comparing the
  token's `epoch` against `users.session_epoch`; any change to how sessions are minted must
  carry and check that claim, or logout silently stops revoking.
- **Do not use the `props` fast-path as the seam (Rev 2 — it is unnecessary *and* unsafe).**
  `propsAuthMiddleware` trusts `c.env.props`, a test-only injection hook compiled into
  production middleware (verified: nothing in production source sets it). Rev 1 proposed
  minting props from an AutQ token via "a future edge/proxy integration". Two problems: the
  callback path makes it unnecessary, and any code path that sets `c.env.props` from request
  data is a **complete authentication bypass** — it skips cookie verification, the household
  lookup, and the epoch check, all at once. A test hook is not a port. Prefer deleting
  `c.env.props` from the production path and injecting test identity through a test-only
  wrapper.
- **The m2m seam is still outside the auth module** — the ingest bearer check in
  `apps/api.ts` (around L234, with its `_NEXT` overlap at L239) is independent of `auth.ts`,
  so `/api/internal/*` can grow JWKS verification on its own schedule. This part of Rev 1
  stands.

### 6.2 Migration strategy table

| App | Build NOW (prep seam) | Change at cutover | Never changes |
|---|---|---|---|
| **RumaQ** | ① Additive migration: nullable `users.autq_sub` (the `google_id` column is the existing external-subject pattern; `autq_sub` is stamped on first AutQ login, no backfill). ② **AutQ OIDC client module** (§6.1): authorize/callback swap plus ID-token verification via `jose` against the cached JWKS, in the **login path only** — the HS256 session middleware is untouched. **Rev 2:** do not hand-roll a second crypto verifier (`jose` is Workers-native and covers JWKS caching, `alg` pinning, claim checks), and do not add an RS256 branch to the session middleware (dead code + algorithm confusion). ③ Extract the ingest bearer check into a config-driven `verifyIngestAuth` (static secret today; `AutqM2mVerifier` implementation added later). ④ One-page decision note: login front-door swaps, session issuance does not | Login routes (`apps/auth.ts` + gateway wiring) call AutQ authorize/callback instead of Google directly; callback upserts by **`google_subject`** (not email — §4.6) → stamps `autq_sub`; session JWT issuance unchanged, `session_epoch` still carried and checked. `/api/internal/*` accepts AutQ m2m tokens (static bearer kept during overlap window, then retired like `HAQITA_INGEST_SECRET`). If §9.10 selects propagation, the epoch claim gains an AutQ-logout dimension | `rumaq_session` cookie semantics; all household logic; `WORKER_JWT_SECRET` (still the session key — only *issuance* provenance changes); `session_epoch` revocation semantics |
| **RumaQ-pipeline** | ① Publish-auth trait: token provider abstraction (static-bearer impl today) in the publish module | Token provider swaps to AutQ `client_credentials` (fetch, cache ≤ 15 min, attach); env gains `AUTQ_TOKEN_ENDPOINT` + client creds in `/etc/rumaq/scraper.env` | Publish contract (`@rumaq/contract`), schedule, store plugins |
| **KajianQ** | Nothing (anonymous-first + one admin credential — there is no duplication to remove yet) | Optional P3: admin login becomes an AutQ relying party; anonymous chat untouched | Chat sessions; Postgres posture |
| **BayiQ** | **Sequencing decision: do not build local OAuth.** BayiQ is the greenfield consumer; its auth MVP is scheduled *after* AutQ A1–A5 (§7) | BayiQ ships as AutQ relying party #1 (PKCE SPA, `skipConsent`) | — |
| **DokumenQ** | Nothing (design already fixed; app-tokens are the correct m2m plane for it) | Nothing in v1. Future option: accept AutQ service tokens as an additional app-token path (§4.6) | "Apps authorize, service serves" split; signed URLs; subjects-opaque rule |
| **TepuQ / homepage / gunbatte / haqita** | Nothing (no user auth; no inter-service secrets) | Nothing | — |
| **vps** | ① `autq/` project directory skeleton (manifest + unit + nginx + sudoers + env example) can be merged ahead of code (service refuses to start without keys — document as intentional). ② DNS row + RESOURCES/DEPLOY entries. ③ Restic/R2 backup stanza | The day AutQ goes live: enable unit, issue clients | Applier/deploy contracts |
| **AutQ** | All of §7 stage 1–2 (this is the "now" work) | n/a — AutQ *is* the cutover | — |

### 6.3 What "NOW" explicitly does not do

- No app redirects users anywhere new; no user-visible change.
- No secret is retired (`GOOGLE_CLIENT_*`, `HAQITA_INGEST_SECRET`, admin credentials all
  keep working until their specific cutover step + soak window).
- No user-visible change and no production token *format* change; the AutQ callback-path
  verifier lands dark behind a flag with tests. It is the one security-sensitive module in
  "NOW" — it gets review attention accordingly, which is cheaper than Rev 1's contortion to
  avoid touching an editable file.
- AutQ is not added to any production dependency graph until the staging smoke gate (A8)
  is green.

---

## 7. "Later + prepare" execution plan

### 7.1 Prep tickets (candidate titles, one line each)

**AutQ repo** (re-issues the T1–T7 *intent*; the old stack tickets are superseded by the PR
referencing this doc):

| # | Candidate title |
|---|---|
| A1 | `Scaffold AutQ Rust service: axum + sqlx/SQLite skeleton, health endpoint, env-file config, systemd-ready build` — **Rev 2: timebox a build-vs-buy check of Rauthy/Kanidm (§4.2) first; if either fits, this ticket shrinks dramatically** |
| A2 | `Google upstream sign-in via openidconnect + bilingual (en/id) login UI + AutQ session cookie (tower-sessions)` |
| A3 | `Minimal OIDC core: /authorize + /token (authorization_code + PKCE) + discovery + JWKS` (**Rev 2: no /userinfo**; `nonce` + RFC 9207 `iss` required) |
| A4 | `Client registry: first-party relying-party + service-client registration, sealed admin path, secret hashing` |
| A5 | `Key management: RS256 keygen runbook, kid rotation with overlap, JWKS versioning + audit log` |
| A6 | `m2m: client_credentials grant, audience-scoped short-TTL tokens, client revocation (offline_access/refresh stays out of scope)` |
| A7 | `vps/autq: manifest, hardened systemd unit, nginx cert-only site, sudoers, deploy.conf, env example, restic→R2 backup + restore drill` |
| A8 | `Staging instance + full login-flow smoke test + OIDC conformance subset (redirect match, state, nonce, code replay, PKCE plain, aud, iss) gating production promotion` — **Rev 2: the conformance subset is the acceptance criterion from §4.3** |
| A9 | `Security hardening: governor rate limits, CSP/secure headers, tracing JSON, fail-closed audit coverage` |
| A10 | `Account deletion cascade: AutQ purge op + documented per-app deletion contract (runbook v1)` |

**RumaQ repo:**

| # | Candidate title |
|---|---|
| R1 | `Add nullable users.autq_sub column (additive migration; stamped on first AutQ login by google_subject, no backfill)` |
| R2 | `AutQ OIDC client in apps/auth.ts: authorize/callback swap + ID-token verification via jose against cached JWKS, behind a flag; HS256 session middleware untouched; session_epoch still enforced (AutQ §6.1)` |
| R3 | `Extract internal-ingest auth into config-driven verifyIngestAuth (static bearer today; JWKS+aud verifier pluggable later)` |
| R4 | `Remove the test-only c.env.props fast-path from production auth, or compile it only in test builds (auth bypass risk — AutQ §6.1)` |
| R5 | `Logout propagation per AutQ §9.10: add an AutQ-logout dimension to session_epoch, or accept per-app logout explicitly` |

**RumaQ-pipeline repo:**

| # | Candidate title |
|---|---|
| P1 | `Publish auth: token-provider abstraction (static-secret impl now; AutQ client-credentials impl at cutover)` |

**BayiQ / KajianQ / vps:**

| # | Candidate title |
|---|---|
| B1 | `Sequence BayiQ auth MVP behind AutQ relying-party integration; build zero local OAuth` |
| K1 | `Optional P3: KajianQ admin login via AutQ (anonymous chat unaffected)` |
| V1 | `vps: autq/ project skeleton + DNS row + RESOURCES/DEPLOY/doctor entries + backup stanza` |

### 7.2 Cutover runbook outline (per consuming app)

The general shape, applied per app in dependency order (BayiQ → pipeline m2m → RumaQ →
KajianQ-admin):

1. **Pre (days)**: AutQ staging green (A8 smoke); production keys generated via runbook;
   client registered for the app; app's prep seams (R1–R4 / P1) already merged and dark.
2. **Shadow**: app build with cutover flag *off* deploys; the new login path is exercised
   in staging and by the owner against production AutQ (owner account only).
3. **Flip**: flag on (or unit enable for VPS apps); first logins create/stamp `autq_sub`
   projections; soak window (≥ 1 week for RumaQ — real households, real sessions).
4. **Overlap verification**: old login path still functional (rollback ready); m2m overlap
   window: both static bearer and AutQ token accepted.
5. **Retire**: old path off; secrets removed (`GOOGLE_CLIENT_*` deletion is manual per
   RumaQ docs; `HAQITA_INGEST_SECRET` promotion follows the existing `_NEXT` mechanics);
   runbook notes archived.

**Rollback story** (every step reversible):

- RumaQ/VPS apps: feature flag off (or `vps-deploy <app> --rollback` for the binary) —
  the old login path and secrets remain deployed through the whole soak, so rollback is a
  flip, not a rebuild.
- AutQ itself: `vps-deploy autq --rollback` restores the previous tree; keys/state live
  outside the swapped tree (`/var/lib/autq`, `/etc/autq`), so a bad binary never loses
  identity state.
- AutQ outage (post-cutover): documented degradation — no new logins/SSO; existing local
  sessions keep working; no data loss. Recovery = restart/rollback; restoration from
  restic per the drilled restore runbook.
- Key compromise: JWKS `kid` rotation runbook (§4.4); client-secret compromise: revoke
  client row + reissue — tokens die within TTL.

### 7.3 Suggested sequencing for the "prepare" half (when the owner says go)

1. vps skeleton (V1) + A1–A3 — AutQ boots and signs in the owner (staging).
2. A4–A6 + R1–R5 + P1 in parallel (AutQ core vs app seams are independent).
3. A7–A9 — staging isolation + hardening; A8 smoke gate becomes the promotion rule.
4. A10 + docs; then this repo's issues #1/#2–#8 are formally closed/superseded by the
   implementation tickets they map to (Appendix B).

---

## 8. Go/no-go criteria for accelerating to "now"

The default plan stays "later + prepare". Acceleration to "now" is justified when the cost
of waiting exceeds the cost of doing it alongside other work. **Accelerate if ≥ 2 of:**

| # | Signal | Why it flips the timing |
|---|---|---|
| G1 | **BayiQ needs auth within ~2 months** | The one consumer that would otherwise build a *new* duplicated Google integration; building it once against AutQ is strictly cheaper |
| G2 | **A second m2m consumer appears** (e.g. DokumenQ MVP nears and another app→service secret would be created) | Each new shared bearer secret increases the rotation surface the m2m design exists to delete |
| G3 | **Secret-rotation pain recurs** (an incident or near-miss involving `HAQITA_INGEST_SECRET`, `WORKER_JWT_SECRET`, or admin credentials) | The revocation/TTL/audit properties in §4.7 are the fix; every repeat incident is a paid-for lesson |
| G4 | **RumaQ plugin-architecture work (PR #401) has landed** and RumaQ has change-capacity | The RumaQ seams (R1–R5) are small, but they touch a codebase under active refactor; sequencing matters |
| G5 | **A contiguous capacity window opens** (DokumenQ MVP ships, or a new human consumer appears — a family member, a second household) | The work needs a multi-day block, not an hour here and there; a second human consumer also raises SSO's value above "duplicate Google setup once more". **Rev 2:** this replaces Rev 1's G5, which listed "A1–A5 pass the smoke test" as a *signal* — that is the build itself, duplicated as a gate below, and it made the rule circular |

**Stay "later + prepare" if:** RumaQ is mid-migration on #401 phases; no new auth consumer
is scheduled within the quarter; the VPS shows disk/memory pressure (RESOURCES notes disk
is scarce — AutQ adds a small SQLite + binary, but a greenfield identity store should not
be squeezed); or the owner's attention is on DokumenQ MVP. The prep tickets (R1–R5, P1, V1)
are deliberately safe to merge under either answer.

**Cost, stated as numbers (Rev 2 — Rev 1 had none, which made this section advisory).**
A1–A10 is a working OIDC provider: scaffold, Google upstream, 5 protocol endpoints, client
registry, key management + rotation, m2m, deploy plumbing, staging + conformance, hardening,
deletion. Realistically **3–6 focused weeks** for a careful solo developer including
debugging and the conformance subset — not 10 tickets of an hour each. Add R1–R5 + P1 + V1
(≈ 1 week, mostly review and tests). Then add the permanent cost, which Rev 1 omitted
entirely: key rotations, restore drills, Rust dependency churn, cert/disk monitoring, and
being the only on-call for a service whose outage blocks every login.

**Ops budget rule (Rev 2):** if steady-state AutQ operations exceed **~2 h/month**, the
build-vs-buy answer has changed and a hosted IdP (Clerk/Auth0/WorkOS-class) or Rauthy
(§4.2) is the better call *regardless of sunk cost*. Write the number down now, so the
decision is made by data later rather than by attachment.

**Hard gates that apply even under acceleration** (promotion blockers, not scheduling
inputs): A8 smoke green **and its OIDC conformance subset green** (§4.3); restore drill
executed once; rollback verified once; no secret values in any repo; staging and production
signing keys provably distinct (§4.4).

---

## 9. Open questions for the owner

Each is harness-askable (AskUserQuestion-style, options + default). Defaults make every
choice reversible later.

| # | Question | Options | Default (if unanswered) |
|---|---|---|---|
| 9.1 | **Signing algorithm** | (a) RS256 — maximum relying-party compatibility; (b) ES256 — shorter tokens, modern. **Rev 2:** the compat argument is weak for a closed set of 3–5 first-party RPs, and Cloudflare Workers Web Crypto verifies both natively, so ES256 costs RumaQ nothing. RS256 remains defensible — but for "any future third-party RP", not for the current set | **RS256** (revisit if any non-first-party RP is ever expected) |
| 9.2 | **AutQ database** | (a) SQLite WAL (self-contained, DokumenQ-consistent, no shared cluster); (b) second database in the existing Postgres 17 cluster (already running, but that cluster is kajianq-owned per RESOURCES) | **SQLite WAL** |
| 9.3 | **SSO cookie scope** | (a) host-only `autq.ahaqqu.com` + redirect-based SSO (§4.5); (b) `Domain=.ahaqqu.com` shared cookie (simpler deep-linking, bigger blast radius, weaker logout semantics) | **(a) host-only** — and Rev 2 makes it enforceable via `__Host-` |
| 9.4 | **`autq.ahaqqu.com` Cloudflare proxy** | (a) DNS-only grey cloud (KajianQ-consistent; in-app rate limiting sees real IPs); (b) orange-cloud proxy (DDoS shielding, hides origin IP, adds a proxy hop); **(c) orange cloud + nginx `real_ip` trusting only Cloudflare ranges and reading `CF-Connecting-IP`** — Rev 2: this was the missing middle option. It keeps real client IPs *and* buys origin hiding + WAF, at the cost of a CF dependency in the login path and config that must be got right (a mistrusted `X-Forwarded-For` is a rate-limit bypass) | **(a) DNS-only** for v1 simplicity; (c) if origin hiding ever matters |
| 9.5 | **m2m token shape** | (a) `client_credentials`, short-TTL (≤ 15 min) aud-scoped JWTs, JWKS-verified; (b) long-lived per-service bearer tokens managed like today's secrets | **(a)** |
| 9.6 | **RumaQ `is_admin` at cutover** | (a) stays RumaQ-local (per-request D1 read, existing SQL runbook survives); (b) moves to an AutQ app-scoped entitlement claim | **(a) stays local** |
| 9.7 | **RumaQ email/password test mode** | (a) stays RumaQ-local (`EMAIL_AUTH_ENABLED`), never migrates; (b) AutQ grows an email provider later (argon2 + verification flows — real scope) | **(a) stays local** |
| 9.8 | **First cutover consumer** | (a) BayiQ (greenfield, no migration risk); (b) RumaQ (the app with real users, biggest payoff, the verifier/ticket work in §6.1–6.2) | **(a) BayiQ** |
| 9.9 | **Google OAuth client topology** | (a) one AutQ-owned Google client for all apps (single secret, single redirect-URI list, matches "the credential lives in exactly one place"); (b) per-app Google clients via AutQ (isolation at the cost of N secrets) | **(a) one client** |
| 9.10 | **Logout propagation** (Rev 2 — was asserted, not decided) | (a) per-app logout only — cheapest, and the honest documentation fix; (b) OIDC Back-Channel Logout endpoint in each RP (AutQ POSTs a signed logout token); (c) per-subject `logout_epoch` that each app compares against its projection, in the `session_epoch` style RumaQ already runs | **(a) per-app, documented as such in §4.5**; upgrade to (c) when a second consumer exists, since (c) reuses machinery RumaQ already has |
| 9.11 | **`sub` after account deletion** (Rev 2 — Rev 1's rules did not compose) | (a) tombstone `google_subject` for a retention window, issue a **new** `sub` on return; (b) reuse the retired `sub` (rejected — resurrects app projections and their domain data); (c) block re-registration entirely | **(a) tombstone + new sub** |
| 9.12 | **Build-vs-buy gate before A1** (Rev 2 — newly surfaced by §4.2) | (a) timeboxed one-afternoon evaluation of Rauthy/Kanidm (may collapse A1–A6, A9 into configuration); (b) skip it and build the first-party core | **(a) evaluate** — the cheapest available way to avoid several weeks of work, and it costs one afternoon |

---

## Appendix A — Evidence references

- AutQ issue #1 (spec: IdP, Better Auth + OIDC Provider, *-Q SSO) and T1–T7 (#2–#8); repo
  at 2 commits (LICENSE, README) — no code to migrate, stack replacement is free.
- RumaQ: `docs/ARCHITECTURE.md` §5 (auth), §8 (pipeline ingest); `backend/src/auth.ts`
  (frozen); `backend/src/types.ts` (env surface); `backend/src/apps/api.ts` ingest check;
  `backend/migrations/0001_schema.sql` (`users.google_id`); PR #401 (core + ports +
  adapters; ports rationale §4.2; graded isolation §4.4).
- DokumenQ `docs/DESIGN.md`: §2.2 trust model; §2.3 app credentials; §4 migration runbook
  shape; §5 invariants (1–9); §7 deployment; §9 owner decisions (Rust, per-node secret,
  domain, backups, GC, AGENTS.md).
- vps: `README.md` (applier, PR-as-deploy), `docs/RESOURCES.md` (box, apps, DNS, env
  files), `docs/ACCESS.md` (identities, grants, boundary), `docs/DEPLOY.md` (artifact
  contract), `docs/APPLIER.md` (manifest grammar), `rumaq/README.md` (scraper env shape).
- App repos: BayiQ, KajianQ (admin-auth), TepuQ, gunbatte, homepage, haqita, MemoriQ.

## Appendix B — Relationship to existing AutQ issues

| Issue | Disposition by this doc |
|---|---|
| #1 (spec) | **Amended**: identity/SSO/OIDC intent kept (§3 table); stack paragraphs (Hono/Workers/D1/Better Auth/wrangler) superseded by §4.2/§5. Close when implementation tickets exist. |
| #2 T1 scaffold | Superseded by A1 (Rust scaffold) |
| #3 T2 Google + login UI | Superseded by A2 |
| #4 T3 JWT + JWKS | Superseded by A3 + A5 |
| #5 T4 OIDC provider + clients | Superseded by A3 + A4 |
| #6 T5 staging | Superseded by A8 (staging = second systemd instance + separate Google client, not wrangler envs) |
| #7 T6 hardening | Superseded by A9 |
| #8 T7 smoke gate | Superseded by A8 (same gate, runbook not workflow) |

New tickets A1–A10, R1–R5, P1, B1, K1, V1 are candidates to file when the owner approves
this design (§7.1).

## Appendix C — Rev 2 review deltas (why this revision exists)

Rev 2 is an independent architecture review pass, not an owner edit. It changes the
*argument and the constraints*, not the owner's *decisions*: hosting (§5), host-only cookie
(§4.5), SQLite (§4.2), RS256 as default (§9.1), the "later + prepare" timing (§8), and
DokumenQ/KajianQ being out of scope all stand. If a future agent reads this document and
wonders why a paragraph contradicts an earlier issue or ticket, this table is the reason.

| # | Area | Rev 1 said | Rev 2 says | Why it changed |
|---|---|---|---|---|
| D1 | §6.1 | `backend/src/auth.ts` is "byte-frozen"; never touch it | **False — no such rule exists.** It was edited in #419, #392, #107, #102, #42 and now contains `session_epoch` revocation | Verified against RumaQ on 2026-11-05: no freeze rule in `AGENTS.md`/`CONTRIBUTING.md`/`docs/`/file header. Note the blast radius is narrower than it first looks: the cutover plan never needed to touch `auth.ts`. The damage was the *workaround* it justified (D2) and the forbidden-zone framing that would have blocked legitimate future fixes |
| D2 | §6.1 | `props` fast-path is the intended future AutQ seam | **Rejected.** `c.env.props` is a test-only hook compiled into prod middleware; minting it from request data is a total auth bypass (skips cookie + household + epoch) | Verified: only `auth.ts` reads it, nothing in production sets it. A test hook is not a port |
| D3 | §7.1 R2/R5 | "Document the seam; auth.ts stays frozen" / "decision note" | Replaced with an **AutQ OIDC client in the callback path** (`jose`-based ID-token verification; the HS256 session middleware untouched) and a **props-removal** ticket | Follows from D1/D2. An intermediate idea — a dual-path verifier *inside* the middleware — was drafted and **withdrawn**: `signJwt` hardcodes HS256 and is called only from `apps/auth.ts`, so the middleware never sees an AutQ token; the branch would be dead code and would invite algorithm confusion |
| D4 | §4.3 | First-party OIDC is low-risk because "the crypto is in libraries" | **Wrong axis.** The risk is protocol state (redirect matching, state/nonce, code replay, PKCE downgrade, mix-up), which libraries do not cover. First-party is defensible for a *closed client set + 5 endpoints + reviewable diff* — and now requires a conformance subset as an acceptance gate | The original analogy (DokumenQ signed-URL MAC) has one verifier and no browser; an OIDC provider has neither property |
| D5 | §4.3/4.4 | `/userinfo` in v1; access tokens to interactive clients | **`/userinfo` dropped**, interactive clients get `id_token` only | With `offline_access` out of scope and a 5-min TTL, an unrefreshable access token makes `/userinfo` dead within minutes. Every needed claim is already in the ID token. Rev 1 left this contradiction unresolved |
| D6 | §4.3/4.4 | No `nonce`; no `iss` response param | `nonce` required and echoed; RFC 9207 `iss` in the authorization response; `at_hash` explicitly not needed | During the RumaQ overlap, one RP legitimately talks to two IdPs — the exact mix-up configuration `iss` exists for. `nonce` absence is the first thing a protocol reviewer flags |
| D7 | §4.4 | RP "re-fetches on unknown `kid`, caches ≥ 15 min" | **Negative cache + refetch rate limit + `ETag`** | Otherwise random `kid` values are an unauthenticated amplification path against AutQ and a Workers-quota drain for every RP |
| D8 | §4.4 | Rotation runbook; unspecified env separation | Staging and production never share keys, DB, or Google client | Shared key material would let a staging compromise forge production tokens |
| D9 | §4.5 | "sign out everywhere means deleting one row" | **Corrected:** AutQ logout ends SSO for new logins only; every RP's local session survives; RumaQ already has its own `session_epoch`. Propagation is open question §9.10 | The claim was false against the design's own §6.1 (RP sessions persist by choice). A wrong revocation claim is dangerous during an incident |
| D10 | §4.5 | `autq_session`, sliding TTL | `__Host-autq_session`, absolute lifetime cap, identifier rotation at login | Browser-enforced host-only; sliding-only refresh means sessions never expire; rotation closes fixation |
| D11 | §4.6 | "upserts by verified email → stamps `autq_sub`" | Join on **`google_subject`**; email only for a logged backfill | `google_id` already exists and is the right key; email reuse converts a legitimate identity change into account takeover |
| D12 | §4.6 | `sub` immutable/never reissued + deletion purges identity | Added the third rule: **tombstone `google_subject`, new `sub` on return** (§9.11) | Rev 1's two rules did not compose — reuse would silently resurrect app projections and domain data |
| D13 | §4.8 | `consumed` flag; no `nonce` column | Transactional consume-and-issue with affected-row-count check; `nonce` stored; `public_jwk` for `private_key_jwt`; `deleted_subjects` tombstones | A read-then-write single-use check is a code-replay race |
| D14 | §4.7 | "basic or private-key-JWT auth" | **`private_key_jwt` preferred**; plus a comparison showing a per-service Ed25519 assertion achieves the same goal with no IdP | A shared client secret is a rotated version of the secret this section exists to delete. For 1–2 services the cheaper option wins on every row except central audit |
| D15 | §4.9 | Invariants 1–9 (crypto and process shaped) | Added 10–16: token binding, JWKS amplification, session integrity, transactional codes, RP-side login-CSRF, deletion reaches projections, secrets never in env | Closes the protocol-state and secret-handling gaps that the old risk model missed |
| D16 | §4.9 item 8 | "GDPR cascade" via manual runbook | Explicit caveat: **not erasure while app projections remain**; tracked obligation, not a closed loop | A runbook is a process, not a mechanism. Rev 1 called it done |
| D17 | §4 | No threat model, non-goals, capacity, scaling limits | New **§4.10 (threat model T1–T14)**, **§4.11 (non-goals)**, **§4.12 (capacity/SLO/RTO/RPO)**, **§4.13 (four multi-instance blockers)** | Without numbers, "scalable" is unfalsifiable and "reliable, not redundant" is an assertion. §4.13 also stops the store trait from implying a Postgres swap unlocks horizontal scale |
| D18 | §5 | "2 vCPU/4 GB box with headroom" | Corrected: RAM/CPU fine, **disk is the constraint**, as `docs/RESOURCES.md` and §8 itself say | Internal contradiction in Rev 1 |
| D19 | §5 | No monitoring; keys backed up next to the DB | Cert/disk/`healthz`/synthetic-login probe; **separate the key backup from the data backup** (rotation is the key recovery path, not a backup) | Nothing in Rev 1 detected an identity outage between deploys; one R2 compromise shouldn't yield data *and* forgery |
| D20 | §8 | No effort estimate; G5 = "A1–A5 pass smoke" as a *signal* | 3–6 weeks + ~1 week of seams; **ops budget rule (≤ 2 h/month or the answer changed)**; G5 replaced with a capacity-window signal | G5 was the build itself, duplicated as a gate — circular. And an unstated cost is a decision made by default |
| D21 | §4.2 | Rejected `oxide-auth` and "Keycloak-class", then built | Added the missing category: **Rauthy / Kanidm** (Rust, single binary — the exact ops shape §5 wants), Hydra, Zitadel/Logto, **and the "no IdP" option** | Rev 1 made first-party look like the only self-hosted choice. It is the best *fit* option, not the only *option* |
| D22 | §0/§2 | "single authentication **and** authorization service"; implied one regime | Authentication front door; **2 of 5 regimes deduplicated**, with a before/after table | Contradicted §4.1, and overstated the payoff the owner is paying several weeks for |
| D23 | §9 | 9.1–9.9 | 9.1/9.4 rationales corrected; **9.10 logout propagation, 9.11 `sub` after deletion, 9.12 build-vs-buy gate** added | Decisions Rev 1 made implicitly (and in one case wrongly) are now explicit and reversible |

**Deliberately unchanged** (so a future reader does not think Rev 2 second-guessed these):
VPS + systemd over Workers; host-only cookie over a domain cookie; SQLite WAL; RS256 as the
default; "AutQ authenticates, apps authorize"; "later + prepare"; DokumenQ's app-token plane
untouched; KajianQ anonymous-first untouched; the A1–A10 ticket shape.

**Reviewer instruction.** D1–D3 are the ones that change what gets built next; everything
else is hardening or argument repair. If only one delta can be acted on, act on D1/D2 —
the rest of §6 and §7.1 inherits their shape.
