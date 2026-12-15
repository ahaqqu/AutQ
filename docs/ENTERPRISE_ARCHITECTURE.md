# AutQ — Enterprise Architecture: one identity service for ahaqqu.com

| | |
|---|---|
| Status | Adopted — A1–A10 implemented; Rev 2 deltas tracked in [docs/DECISIONS.md](DECISIONS.md) |
| Supersedes | The **tech stack** of ahaqqu/AutQ#1 and T1–T7 (#2–#8). Supersedes **nothing else** — the identity intent is kept and re-derived below. |
| Consistency | ahaqqu/DokumenQ `docs/DESIGN.md` (§2.2 trust model, §5 security invariants, §9 resolved decisions); ahaqqu/vps host patterns |
| Scope | Design only. No implementation lives in this document. |
| Written | 2026-11-04 |

AutQ becomes the single authentication and authorization service for every product on
ahaqqu.com, written in **Rust**. The migration timing decision is already made:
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
   `/authorize`, `/token` (authorization_code + PKCE, client_credentials), `/userinfo`, logout.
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
- **RumaQ**: `AGENTS.md`, `docs/ARCHITECTURE.md`, `backend/src/auth.ts` (byte-frozen),
  `backend/src/types.ts`, migration `0001_schema.sql` (`users.google_id`), the ingest secret
  check in `backend/src/apps/api.ts`, and the plugin-architecture design PR ahaqqu/RumaQ#401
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

---

## 3. What the original AutQ spec got right, and what is stack-obsolete

AutQ#1 (and T1–T7) were written against a Hono + Better Auth + Cloudflare D1/Workers stack.
The owner has decided AutQ is **Rust**. Verdict per concern:

| Concern in AutQ#1 / T1–T7 | Verdict | Where it lands here |
|---|---|---|
| Central IdP for the *-Q family; Google sign-in in exactly one place | **Keep** (the founding intent) | §4.1, §4.3 |
| OIDC provider: authorization, token, userinfo, JWKS, discovery endpoints | **Keep** | §4.3–4.4 |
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
| "Files ≤ 300 lines, ≤ 5 direct deps" guardrail, Valibot boundary validation, Logger adapter, memory-D1 test seam, Schemathesis | **Keep the intent**, re-expressed in Rust (first-party validators, `tracing`, `axum`-in-process tests; schema-fuzz is a staging concern, not v1). The dep **count** half is superseded by AGENTS.md rule 8's grouping (24 direct deps at the A1–A10 cutover); the ≤300-line half now scopes to `src/` | §4.2, §7 |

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
| HTTP layer | **`axum`** (+ `tower`, `tower-http`: trace; timeout/body-limit not wired in v1) | The de-facto Rust async HTTP framework; tower middleware ecosystem matches the rate-limit/headers needs; `tower::ServiceExt::oneshot` gives in-process route tests (the old spec's `api.request` seam) |
| Async runtime | **`tokio`** (full) | axum's native runtime |
| Database | **`sqlx`** with **SQLite** (WAL mode), compile-time-checked queries, `sqlx::migrate` | Matches DokumenQ's one-binary/one-disk self-containment and the vps rule that AutQ must not share KajianQ's Postgres cluster; query profile is tiny (point lookups); upgrade path: all DB access behind an internal store trait so a Postgres move is a reimplementation, not a rewrite |
| JWT sign/verify | **`jsonwebtoken`** | Maintained standard; RS256 (and ES256) via `rsa`/`pkcs8`; JWKS JSON served with `serde_json` (the format is small and stable — no extra dependency warranted) |
| Google upstream (AutQ is *Google's* client) | **`openidconnect`** (built on `oauth2`) | Battle-tested client-side OIDC: discovery, code exchange, ID-token validation against Google's JWKS; removes bespoke crypto from the one leg that talks to an external IdP |
| SSO session | **`tower-sessions`** + SQLite store (or the same `sqlx` session table) | Public trusted session-management crate (project rule: use public trusted libraries for common logic like auth); server-side sessions → logout/revocation is a row delete, satisfying the "sign out ends the SSO session" story |
| Password hashing (only if a local account path is ever added) | **`argon2`** | RustCrypto standard; **v1 has no password login — Google only**, per AutQ#1 |
| Input validation | first-party validators (`routes/admin_validate.rs`) | The Valibot-at-every-boundary intent, Rust-side, with zero extra deps — `garde`-shaped checks, no `garde` crate |
| Logging | **`tracing`** + `tracing-subscriber` (JSON) | Structured JSON via the Logger-adapter intent |
| Rate limiting | **`governor`** (in-process token bucket) | No Redis dependency; login/token endpoints per-IP + per-client; adequate at this scale (matches DokumenQ's per-app buckets) |
| HTTP client (Google only) | **`reqwest`** with rustls | Static-binary friendly (no OpenSSL), TLS via system roots |
| Config | **`clap`** + systemd `EnvironmentFile=` | Matches the vps env-file pattern (`/etc/autq/autq.env`, 0600); secrets via `*_FILE` indirection |

Deliberately **not** used: any OIDC-provider framework crate (`oxide-auth` — maintenance is
spotty and its abstractions target generic OAuth2, not the narrow first-party profile we
need), Keycloak-class systems (multi-person ops, not one-person ops).

### 4.3 OIDC provider approach: minimal first-party core (recommendation)

**Recommendation: implement a minimal first-party OIDC core on axum** (~5 endpoints), using
`jsonwebtoken` for signing and `openidconnect` only for the Google leg.

Endpoint surface (all of it; nothing else in v1):

| Endpoint | Notes |
|---|---|
| `GET /.well-known/openid-configuration` | Discovery; advertises scopes `openid email profile`, `response_types=code`, `grant_types=authorization_code,client_credentials` |
| `GET /.well-known/jwks.json` | Public signing keys with `kid` |
| `GET /authorize` | Authorization-code flow, PKCE **required** for all clients; unauthenticated → 302 to the login UI; already-authenticated → immediate 302 back (the SSO auto-complete from AutQ#1) |
| `POST /token` | `authorization_code` (+PKCE verify) and `client_credentials` (service clients only) |
| `POST /logout` | Ends the AutQ SSO session (session id destroyed); per the user story "sign out of AutQ ends the SSO session". No `/userinfo` in v1 (D5: the ID token carries the identity); RP-initiated logout (`id_token_hint`/`post_logout_redirect_uri`) deferred — deltas live in [docs/DECISIONS.md](DECISIONS.md) |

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

Why first-party is safe *here*: the endpoints are state machines over well-specified
formats, the crypto lives in `jsonwebtoken`/`ring` (not ours), and the client set is
closed and trusted. The risk profile is closer to DokumenQ's signed-URL MAC (already
accepted as first-party) than to a public multi-tenant IdP.

### 4.4 Token issuance — JWT + JWKS + rotation

- **ID tokens**: RS256, `iss=https://autq.ahaqqu.com`, `aud=<client_id>`, `sub` (stable,
  never reissued, ULID), `email`, `email_verified`, `name`, `picture`, `iat`/`exp` (TTL
  5 min). No household, no app-domain roles in v1 tokens (§4.6).
- **Access tokens** (client_credentials, service clients): RS256 JWT, `aud=<target-service>`
  (e.g. `aud=rumaq-api`), `sub=<service_id>`, `scope` claims, TTL ≤ 15 min. The caller
  caches until near-expiry; a nightly pipeline fetches one token per publish run.
  Authorization-code RPs receive a different bearer `access_token` in the token response
  (D5, #50): opaque — 32 random bytes, base64url, minted per issuance, never stored or
  logged, not a JWT — with `token_type: "Bearer"` and `expires_in` = the ID-token TTL
  (300); nothing verifies or consumes it in v1, it is reserved for the future
  userinfo/API surface.
- **JWKS**: `kid` on every key; the JWKS document serves current + overlapping keys.
- **Rotation runbook** (operational, not automated — as AutQ#1 decided): generate new key
  (new `kid`), deploy both keys → wait ≥ max token TTL + JWKS cache TTL → remove old key.
  This is the generalization of RumaQ's existing `HAQITA_INGEST_SECRET_NEXT` pattern:
  same two-step "accept successor, then promote" discipline, now keyed by `kid` and
  measured in minutes instead of deploy cycles.
- **Relying-party verification is local**: apps fetch JWKS (fetch-on-miss, re-fetch on
  unknown `kid`, cache ≥ 15 min) and verify offline. AutQ is never in the request path of
  an authenticated API call.

### 4.5 SSO session strategy — cookie domain

- AutQ sets **one** session cookie: `autq_session`, `Domain` unset (**host-only**
  `autq.ahaqqu.com`), `HttpOnly`, `Secure`, `SameSite=Lax`, server-side session row in
  SQLite (revocable), TTL with sliding refresh.
- **No `Domain=.ahaqqu.com` cookie.** SSO across subdomains works by **redirects**: app →
  `GET /authorize` → AutQ sees its own cookie → immediate redirect back with a code. This
  is exactly the flow AutQ#1 describes ("AutQ sets a session cookie on its own domain"),
  and it is strictly safer than a shared domain cookie: a compromise of any one subdomain
  (today: homepage, kajianq, gunbatte, tepuq, rumaq, dokumenq…) can never read the SSO
  session, and "sign out everywhere" means deleting one row.
- `SameSite=Lax` is sufficient: the OIDC dance is top-level GET navigations; only the
  `POST /token` backchannel is cross-origin, and that is server-to-server.
- Availability story (unchanged from AutQ#1): AutQ down ⇒ **new logins and new SSO
  sessions** fail with a clear error; every app's existing local session keeps working,
  because verification is local.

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
   basic or private-key-JWT auth) — cached ≤ 15 min.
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

### 4.8 Data model sketch (SQLite, WAL)

```
users(id PK, sub UNIQUE, google_subject, email, email_verified, name, picture, created_at, updated_at)
clients(id PK, client_id UNIQUE, kind 'rp'|'service', redirect_uris JSON, post_logout_uri,
        scopes JSON, audiences JSON, skip_consent, pkce_required, secret_hash, created_at, revoked_at)
app_grants(subject, client_id, status CHECK IN ('allow','denied'), created_at, PRIMARY KEY(subject, client_id))
sessions — tower-sessions store table (opaque, created by SqliteStore::migrate())
         + session_owners(session_id PK, user_id)                  -- AutQ SSO session
auth_codes(code_hash PK, client_id, redirect_uri, pkce_challenge, subject, scope, nonce, expires_at, consumed, auth_time)
oidc_keys(kid PK, alg, public_jwk JSON, not_before, not_after, retired_at)  -- private halves in 0600 key files
audit_log(id, ts, actor, action, client_id, subject_tag, ip, result, detail) -- append-only, rows outlive everything
schema_migrations(version, applied_at)
```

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
9. **Structured JSON logs** via `tracing`; no ambient credential logging.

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
| Cost | 2 vCPU/4 GB box with headroom (KajianQ + gunbatte + scraper co-exist today); AutQ is a small static binary + SQLite | Free-tier friendly — but free-tier request budget becomes an identity-availability constraint |

Trade-off stated honestly: the VPS becomes a harder dependency (it already is — KajianQ and
gunbatte are DNS-only on the same box). Mitigations are procedural and already chosen in
AutQ#1: staging smoke gate blocks promotion, `vps-deploy autq --rollback` is the fast
revert, apps' local sessions ride out downtime, and restic backups go off-box to R2
(DokumenQ §5.6 pattern; restore drill is an acceptance criterion).

Deployment specifics (to be encoded in vps PR, ticket A7):

- `autq/` top-level project dir (its own service — **not** inside `rumaq/`): `manifest`,
  `systemd/autq.service` (hardening: `NoNewPrivileges`, `ProtectSystem=strict`,
  `ReadWritePaths=/srv/autq`, dedicated `autq` user, `MemoryMax` cap), nginx vhost, certbot
  **cert-only** lineage (the KajianQ pattern — template stays authoritative), sudoers
  fragment, `deploy.conf`, `env/autq.env.example` (names only, `CHANGE_ME`).
- DNS row `autq.ahaqqu.com` A → box, **DNS-only** (grey cloud, KajianQ-consistent: in-app
  per-IP rate limiting stays meaningful and certbot stays simple). Open question §9.4.
- `/srv/autq` (code) + `/var/lib/autq` (SQLite state, preserved across swaps) +
  `/etc/autq` (0700, env + `secrets/` 0600).
- Backups: nightly `sqlite3 .backup` snapshot + key-file copy, restic client-side-encrypted
  to R2; **restore drill executed once** before MVP is done (DokumenQ §5.6 rule).

---

## 6. Per-app migration strategy — build NOW vs change at cutover

The timing decision is made: **later + prepare**. Everything in "NOW" is behavior-preserving,
shippable independently, and valuable even if cutover never happens. Nothing in "NOW" edits
a frozen file.

### 6.1 The RumaQ frozen-file analysis (read this first)

`backend/src/auth.ts` is byte-frozen (ahaqqu/RumaQ AGENTS.md). It contains: JWT
sign/verify (HS256), password hash/verify, `randomState`, `ACTIVE_HOUSEHOLD_SQL`, and
`propsAuthMiddleware` — which is imported by `index.ts`, `gateway.ts`, and the four domain
apps. The migration seam **must not require touching it, ever** — and the target design is
built so it doesn't:

- **The verifier survives cutover untouched.** `propsAuthMiddleware` verifies the
  `rumaq_session` cookie (HS256, `WORKER_JWT_SECRET`). At cutover, RumaQ keeps issuing that
  same cookie — the AutQ authorization-code callback replaces the *Google* code exchange
  inside `apps/auth.ts` (a different, unfrozen file), then signs the same session JWT with
  the same secret. Verification, households, `props` fast-path: byte-identical behavior.
- **The `props` fast-path is the injection seam that already exists.** `AuthProps` in
  `types.ts` (`userId` + `householdId`) lets a caller bypass cookie verification. A future
  edge/proxy integration could mint props from an AutQ token without touching `auth.ts` —
  documented as the port, not built now (YAGNI until cutover proves it needed).
- **The m2m seam is outside the freeze.** The ingest bearer check lives in
  `apps/api.ts` (~L234) — unfrozen — so `/api/internal/*` can grow JWKS verification when
  the pipeline cutover happens.

### 6.2 Migration strategy table

| App | Build NOW (prep seam) | Change at cutover | Never changes |
|---|---|---|---|
| **RumaQ** | ① Additive migration: nullable `users.autq_sub` (the `google_id` column is the existing external-subject pattern; `autq_sub` is stamped on first AutQ login, no backfill). ② JWKS fetcher + RS256 verify lib in `backend/src` (e.g. `ports/`), unit-tested against vectors, unused behind a flag. ③ Extract the ingest bearer check into a config-driven `verifyIngestAuth` (static secret today; `AutqM2mVerifier` implementation added later). ④ One-page decision note: login front-door swaps, session verification does not | Login routes (`apps/auth.ts` + gateway wiring) call AutQ authorize/callback instead of Google directly; callback upserts by verified email → stamps `autq_sub`; session JWT issuance unchanged. `/api/internal/*` accepts AutQ m2m tokens (static bearer kept during overlap window, then retired like `HAQITA_INGEST_SECRET`) | `backend/src/auth.ts` (byte-frozen); `rumaq_session` cookie semantics; all household logic; `WORKER_JWT_SECRET` (still the session key — only *issuance* provenance changes) |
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
- No token format in production changes; the JWKS/RS256 modules land dark, behind flags,
  with tests.
- AutQ is not added to any production dependency graph until the staging smoke gate (A8)
  is green.

---

## 7. "Later + prepare" execution plan

### 7.1 Prep tickets (candidate titles, one line each)

**AutQ repo** (re-issues the T1–T7 *intent*; the old stack tickets are superseded by the PR
referencing this doc):

| # | Candidate title |
|---|---|
| A1 | `Scaffold AutQ Rust service: axum + sqlx/SQLite skeleton, health endpoint, env-file config, systemd-ready build` |
| A2 | `Google upstream sign-in via openidconnect + bilingual (en/id) login UI + AutQ session cookie (tower-sessions)` |
| A3 | `Minimal OIDC core: /authorize + /token (authorization_code + PKCE) + /userinfo + discovery + JWKS` |
| A4 | `Client registry: first-party relying-party + service-client registration, sealed admin path, secret hashing` |
| A5 | `Key management: RS256 keygen runbook, kid rotation with overlap, JWKS versioning + audit log` |
| A6 | `m2m: client_credentials grant, audience-scoped short-TTL tokens, client revocation (offline_access/refresh stays out of scope)` |
| A7 | `vps/autq: manifest, hardened systemd unit, nginx cert-only site, sudoers, deploy.conf, env example, restic→R2 backup + restore drill` |
| A8 | `Staging instance + full login-flow smoke test gating production promotion` |
| A9 | `Security hardening: governor rate limits, CSP/secure headers, tracing JSON, fail-closed audit coverage` |
| A10 | `Account deletion cascade: AutQ purge op + documented per-app deletion contract (runbook v1)` |

**RumaQ repo:**

| # | Candidate title |
|---|---|
| R1 | `Add nullable users.autq_sub column (additive migration; stamped on first AutQ login, no backfill)` |
| R2 | `Define the identity port: document IdentityVerifier seam at the gateway/props boundary; auth.ts stays byte-frozen` |
| R3 | `Extract internal-ingest auth into config-driven verifyIngestAuth (static bearer today; JWKS+aud verifier pluggable later)` |
| R4 | `Ship JWKS fetcher + RS256 verifier module with unit tests (dark behind a flag)` |
| R5 | `Decision note: AutQ cutover swaps the login front-door only; rumaq_session issuance and verification unchanged` |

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
| G5 | **AutQ A1–A5 pass the staging smoke test** and the restore drill is executed | The hard readiness gate — no acceleration past it regardless of other signals |

**Stay "later + prepare" if:** RumaQ is mid-migration on #401 phases; no new auth consumer
is scheduled within the quarter; the VPS shows disk/memory pressure (RESOURCES notes disk
is scarce — AutQ adds a small SQLite + binary, but a greenfield identity store should not
be squeezed); or the owner's attention is on DokumenQ MVP. The prep tickets (R1–R5, P1, V1)
are deliberately safe to merge under either answer.

**Hard gates that apply even under acceleration** (promotion blockers, not scheduling
inputs): A8 smoke green; restore drill executed once; rollback verified once; no secret
values in any repo.

---

## 9. Open questions for the owner

Each is harness-askable (AskUserQuestion-style, options + default). Defaults make every
choice reversible later.

| # | Question | Options | Default (if unanswered) |
|---|---|---|---|
| 9.1 | **Signing algorithm** | (a) RS256 — maximum relying-party compatibility; (b) ES256 — shorter tokens, modern | **RS256** |
| 9.2 | **AutQ database** | (a) SQLite WAL (self-contained, DokumenQ-consistent, no shared cluster); (b) second database in the existing Postgres 17 cluster (already running, but that cluster is kajianq-owned per RESOURCES) | **SQLite WAL** |
| 9.3 | **SSO cookie scope** | (a) host-only `autq.ahaqqu.com` + redirect-based SSO (§4.5); (b) `Domain=.ahaqqu.com` shared cookie (simpler deep-linking, bigger blast radius, weaker logout semantics) | **(a) host-only** |
| 9.4 | **`autq.ahaqqu.com` Cloudflare proxy** | (a) DNS-only grey cloud (KajianQ-consistent; in-app rate limiting sees real IPs); (b) orange-cloud proxy (DDoS shielding, hides origin IP, adds proxy hop to logins) | **(a) DNS-only** |
| 9.5 | **m2m token shape** | (a) `client_credentials`, short-TTL (≤ 15 min) aud-scoped JWTs, JWKS-verified; (b) long-lived per-service bearer tokens managed like today's secrets | **(a)** |
| 9.6 | **RumaQ `is_admin` at cutover** | (a) stays RumaQ-local (per-request D1 read, existing SQL runbook survives); (b) moves to an AutQ app-scoped entitlement claim | **(a) stays local** |
| 9.7 | **RumaQ email/password test mode** | (a) stays RumaQ-local (`EMAIL_AUTH_ENABLED`), never migrates; (b) AutQ grows an email provider later (argon2 + verification flows — real scope) | **(a) stays local** |
| 9.8 | **First cutover consumer** | (a) BayiQ (greenfield, no migration risk); (b) RumaQ (the app with real users, biggest payoff, frozen-file care needed) | **(a) BayiQ** |
| 9.9 | **Google OAuth client topology** | (a) one AutQ-owned Google client for all apps (single secret, single redirect-URI list, matches "the credential lives in exactly one place"); (b) per-app Google clients via AutQ (isolation at the cost of N secrets) | **(a) one client** |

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
