# AutQ — Enterprise Architecture: one identity service for ahaqqu.com

| | |
|---|---|
| Status | Draft — for owner review |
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
| Config | **`clap`** + systemd `EnvironmentFile=` | Matches the vps env-file pattern (`/etc/autq/autq.env`, 0600); secrets via `*_FILE` indirection |

Deliberately **not** used: any OIDC-provider framework crate (`oxide-auth` — maintenance is
spotty and its abstractions target generic OAuth2, not the narrow first-party profile we
need), Keycloak-class systems (multi-person ops, not one-person ops).

### 4.3 OIDC provider approach: minimal first-party core (recommendation)

**Recommendation: implement a minimal first-party OIDC core on axum** (~6 endpoints), using
`jsonwebtoken` for signing and `openidconnect` only for the Google leg.

Endpoint surface (all of it; nothing else in v1):

| Endpoint | Notes |
|---|---|
| `GET /.well-known/openid-configuration` | Discovery; advertises scopes `openid email profile`, `response_types=code`, `grant_types=authorization_code,client_credentials` |
| `GET /.well-known/jwks.json` | Public signing keys with `kid` |
| `GET /authorize` | Authorization-code flow, PKCE **required** for all clients; unauthenticated → 302 to the login UI; already-authenticated → immediate 302 back (the SSO auto-complete from AutQ#1) |
| `POST /token` | `authorization_code` (+PKCE verify) and `client_credentials` (service clients only) |
| `GET /userinfo` | `sub`, `email`, `email_verified`, `name`, `picture` |
| `GET /logout` (+ RP-initiated `id_token_hint`/`post_logout_redirect_uri`) | Ends the AutQ session; per the user story "sign out of AutQ ends the SSO session" |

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
app_grants(subject, client_id, status, created_at, PRIMARY KEY(subject, client_id))
sessions(id PK, user_id, created_at, expires_at, last_seen_at)          -- AutQ SSO session
auth_codes(code_hash PK, client_id, redirect_uri, pkce_challenge, subject, scope, expires_at, consumed)
oidc_keys(kid PK, alg, public_jwk JSON, not_before, not_after, retired_at)  -- private halves in 0600 key files
audit_log(id, ts, actor, action, client_id, subject_tag, ip, result)    -- append-only, rows outlive everything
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
