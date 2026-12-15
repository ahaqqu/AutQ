#!/usr/bin/env node
// A8 full login-flow smoke test (§7.1 A8): the COMPLETE OIDC journey against
// a live staging deployment — redirect → Google (staging client) → callback
// → token exchange → JWKS verification.
//
// This script ACTS AS the relying party: it registers nothing, spins a local
// callback listener as the RP redirect target, drives a headless browser
// through AutQ's /login and the staging Google client, completes the PKCE
// code exchange at /token, and verifies the ID token against /.well-known/
// jwks.json — the §4.3 acceptance journey, end to end.
//
// Prereqs (documented in README.md in this dir):
//   npm ci && npx playwright install chromium
//   - staging reachable, `smoke-probe` RP registered with the callback origin
//     (run with SMOKE_FIXED_PORT=<port> and register that exact URI — exact
//     redirect match allows no wildcards)
//   - SMOKE_GOOGLE_EMAIL / SMOKE_GOOGLE_PASSWORD are OPTIONAL: the persistent
//     profile carries the DEDICATED staging account's session (never
//     production credentials — D8), and a live session is never asked for
//     them. Provided, they are typed only if Google actually asks. Unset,
//     nothing is ever typed — if Google asks anyway, the run aborts with
//     re-warm instructions instead of risking a wrong password.
//
// Usage:
//   node smoke.mjs [--base-url https://autq-staging.ahaqqu.com]

import http from "node:http";
import crypto from "node:crypto";
import os from "node:os";
import path from "node:path";
import { chromium } from "playwright";
import { tokenResponseChecks } from "./token-response.mjs";

const args = process.argv.slice(2);
const flag = (name, fallback) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 && args[i + 1] ? args[i + 1] : fallback;
};

const BASE_URL = (flag("base-url", process.env.SMOKE_BASE_URL ?? "https://autq-staging.ahaqqu.com")).replace(/\/$/, "");
const GOOGLE_EMAIL = process.env.SMOKE_GOOGLE_EMAIL;
const GOOGLE_PASSWORD = process.env.SMOKE_GOOGLE_PASSWORD;
const CLIENT_ID = flag("client-id", process.env.SMOKE_CLIENT_ID ?? "smoke-probe");
const HEADLESS = !process.env.SMOKE_HEADED;
// A8's exact redirect match (§4.9 item 2) allows no wildcards, so the
// callback URI must be a REGISTERED literal: set SMOKE_FIXED_PORT to pin
// the listener (register http://127.0.0.1:<port>/callback on the probe RP
// once). Unset, the listener binds an ephemeral port and AutQ would reject
// the authorize redirect as unregistered.
const FIXED_PORT = Number.parseInt(process.env.SMOKE_FIXED_PORT ?? "", 10);

// Credentials are optional (audit 2026-11-15 follow-up): the persistent
// profile keeps the staging account signed in, so the normal run never
// needs them. Without them the script refuses to type ANYTHING — if the
// session has died and Google asks, it aborts with re-warm instructions
// instead of typing a placeholder password into Google's anti-abuse flow.
const CREDS_PROVIDED = Boolean(GOOGLE_EMAIL && GOOGLE_PASSWORD);
const CREDS_REWARM =
  "Google asked for a login and no credentials were provided. " +
  "Re-warm the profile session attended, then rerun:\n" +
  "  SMOKE_HEADED=1 SMOKE_GOOGLE_EMAIL=<staging-bot> SMOKE_GOOGLE_PASSWORD=… " +
  `node scripts/smoke/smoke.mjs --base-url ${BASE_URL}`;
if (!CREDS_PROVIDED) {
  console.error(
    "note: SMOKE_GOOGLE_EMAIL/PASSWORD unset — relying on the profile session " +
      "(nothing will be typed; the run aborts cleanly if Google asks)",
  );
}

const b64url = (buf) => buf.toString("base64url");
const sha256 = (s) => crypto.createHash("sha256").update(s).digest();
const verifier = b64url(crypto.randomBytes(48));
const challenge = b64url(sha256(verifier));
const state = b64url(crypto.randomBytes(24));
const nonce = b64url(crypto.randomBytes(24));

const checks = [];
const check = (name, ok, detail = "") => {
  checks.push({ name, ok, detail });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}  ${detail}`);
};

// Local RP callback listener (the redirect_uri registered as smoke-probe's).
const listen = (port) =>
  new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      res.writeHead(200).end("smoke callback received");
      const url = new URL(req.url, "http://127.0.0.1");
      server.emit("callback", url);
    });
    server.listen(port, "127.0.0.1", () => resolve({ server, port: server.address().port }));
  });

const { server, port } = await listen(Number.isInteger(FIXED_PORT) && FIXED_PORT > 0 ? FIXED_PORT : 0);
const redirectUri = `http://127.0.0.1:${port}/callback`;

const callbackPromise = new Promise((resolve, reject) => {
  const timer = setTimeout(() => reject(new Error("no callback within 120s")), 120_000);
  server.on("callback", (url) => {
    clearTimeout(timer);
    resolve(url);
  });
});

// The single exit path: close the callback listener, print the tally, exit
// non-zero when anything failed. Used by the normal ending AND by the
// id_token guard, which must skip the JWKS leg but still end legibly.
const finish = () => {
  server.close();
  let failed = 0;
  for (const c of checks) if (!c.ok) failed += 1;
  console.log("---");
  console.log(`${checks.length} checks, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
};

// 1. Discovery (the RP configures itself from it — no hardcoded endpoints).
const discovery = await fetch(`${BASE_URL}/.well-known/openid-configuration`).then((r) => r.json());
check("discovery.issuer", discovery.issuer === BASE_URL, `issuer=${discovery.issuer}`);
check("discovery.rs256", (discovery.id_token_signing_alg_values_supported ?? []).includes("RS256"));

// 2. Drive the browser through AutQ → Google → callback.
const authorizeUrl = new URL(discovery.authorization_endpoint);
authorizeUrl.searchParams.set("response_type", "code");
authorizeUrl.searchParams.set("client_id", CLIENT_ID);
authorizeUrl.searchParams.set("redirect_uri", redirectUri);
authorizeUrl.searchParams.set("scope", "openid email profile");
authorizeUrl.searchParams.set("state", state);
authorizeUrl.searchParams.set("nonce", nonce);
authorizeUrl.searchParams.set("code_challenge", challenge);
authorizeUrl.searchParams.set("code_challenge_method", "S256");

// Persistent profile + AutomationControlled off: Google's anti-abuse
// redirects automation-marked browsers to /signin/rejected at the
// identifier step (found live in the staging Gate 3 run, 2026-11). The
// profile dir keeps the staging account's session — which also means the
// password is only typed when Google asks for it. The profile lives
// OUTSIDE the repo and holds only the DEDICATED staging account.
const profileDir =
  process.env.SMOKE_PROFILE_DIR ?? path.join(os.homedir(), ".cache", "autq-smoke-profile");
const context = await chromium.launchPersistentContext(profileDir, {
  headless: HEADLESS,
  args: ["--disable-blink-features=AutomationControlled", "--window-size=1100,850"],
  userAgent:
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  viewport: null,
});
const page = context.pages()[0] ?? (await context.newPage());
// A credential-entry point appeared without credentials provided. Refuse to
// type anything (a wrong password typed into Google is how bot accounts get
// flagged) and point the operator at the attended re-warm.
const refuseWithoutCreds = () => {
  throw Object.assign(new Error(CREDS_REWARM), { cleanAbort: true });
};
try {
  await page.goto(authorizeUrl.toString(), { waitUntil: "networkidle" });

  // An existing SSO session (the normal second run — and exactly what a
  // restore produces) turns the whole leg into a redirect chain: /authorize
  // answers with the callback directly, no login page and no Google hop.
  // The final URL is the callback listener's, so branch on it.
  const callbackOrigin = "http://127.0.0.1";
  const fastPath = page.url().startsWith(callbackOrigin);
  let googleHopped = false;

  if (!fastPath) {
    // AutQ /login: click the Google button (bilingual — match by role/text).
    const googleButton = page.locator('a.button[href*="/login/google"]');
    await googleButton.waitFor({ timeout: 15_000 });
    check("autq.login_page_rendered", true, await page.title());
    await googleButton.click();

    // Google staging login. The interstitial set depends on session state:
    //   fresh → identifier (type=text id=identifierId; Google also plants a
    //     hidden type=password decoy — use stable ids, not types)
    //   saved session → account chooser (data-identifier=<email>)
    //   first authorize for this client → consent screen ("Continue")
    // With a warm Google session + remembered consent the hop is TRANSIENT
    // inside the redirect chain (accounts.google.com may never be the
    // settled URL — found live during the restore drill), so race the
    // Google hop against the callback arriving and branch on the outcome.
    const googleOrCallback = await Promise.race([
      page.waitForURL(/accounts\.google\.com/, { timeout: 30_000 }).then(() => "google").catch(() => "timeout"),
      page.waitForURL((u) => String(u).startsWith(callbackOrigin), { timeout: 30_000 }).then(() => "callback"),
    ]);
    googleHopped = googleOrCallback === "google";
    check("autq.login_flow_progressed", true, googleOrCallback);
  } else {
    check("autq.sso_fast_path", true, "authorize answered with the callback directly (live SSO session)");
  }

  if (googleHopped) {
    const identifier = page.locator("#identifierId");
    if (await identifier.waitFor({ timeout: 10_000 }).then(() => true).catch(() => false)) {
      if (!CREDS_PROVIDED) refuseWithoutCreds();
      await identifier.fill(GOOGLE_EMAIL);
      await page.keyboard.press("Enter");
    }
    const passwd = page.locator('input[name="Passwd"]');
    if (await passwd.waitFor({ timeout: 20_000 }).then(() => true).catch(() => false)) {
      if (!CREDS_PROVIDED) refuseWithoutCreds();
      await passwd.fill(GOOGLE_PASSWORD);
      await page.keyboard.press("Enter");
    }
    // Account chooser: without credentials we cannot know which account to
    // pick, so ANY chooser aborts; with them, match the staging account.
    const chooser = page.locator(
      CREDS_PROVIDED ? `[data-identifier="${GOOGLE_EMAIL}"]` : "[data-identifier]",
    );
    if (await chooser.waitFor({ timeout: 10_000 }).then(() => true).catch(() => false)) {
      if (!CREDS_PROVIDED) refuseWithoutCreds();
      await chooser.click();
    }
    // Google's current consent screen: a "Continue" button (the old
    // #submit_approve_access id is gone). Approval is remembered per
    // account+client, so later runs skip this screen entirely. Consent
    // involves no credentials — click it whenever shown.
    const approve = page.locator('button:has-text("Continue")');
    if (await approve.waitFor({ timeout: 10_000 }).then(() => true).catch(() => false)) {
      await approve.click();
    }
    await page.waitForURL((u) => !String(u).includes("accounts.google.com"), { timeout: 60_000 });
  }
} catch (err) {
  if (err?.cleanAbort) {
    // No check spam, no stack trace: one actionable line, clean exit code.
    console.error(`ABORT: ${CREDS_REWARM}`);
    process.exitCode = 3;
  } else {
    throw err;
  }
} finally {
  // The callback may race the waitForURL; give it a beat before teardown.
  await page.waitForTimeout(500);
  await context.close();
}

// 3. The RP receives code + state + iss (RFC 9207).
const cb = await callbackPromise;
check("rp.callback_received", true, cb.pathname);
check("rp.state_match", cb.searchParams.get("state") === state, "T2: state bound by the RP");
check("rp.iss_pinned", cb.searchParams.get("iss") === BASE_URL, "T3: RFC 9207 iss matches configured issuer");
const code = cb.searchParams.get("code");
check("rp.code_received", !!code);

// 4. Token exchange (PKCE verifier) at the discovered token endpoint.
const tokenResponse = await fetch(discovery.token_endpoint, {
  method: "POST",
  headers: { "content-type": "application/x-www-form-urlencoded" },
  body: new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: redirectUri,
    client_id: CLIENT_ID,
    code_verifier: verifier,
  }),
});
const token = await tokenResponse.json();
// #52: the 2026-11-14 run passed 17/17 against a response no standards-
// compliant RP could consume because this was one compound check. Each
// property of the token shape now fails by name (see token-response.mjs).
const shapeChecks = tokenResponseChecks(token, tokenResponse.status);
for (const c of shapeChecks) check(c.name, c.ok, c.detail);

// #54: check() records and continues — a response without a usable id_token
// would otherwise crash the JWKS leg below at token.id_token.split(".") with
// an uncaught TypeError (no tally, no clean teardown). The ID-token/JWKS
// checks cannot run without an ID token, so end the run here, legibly.
if (!shapeChecks.some((c) => c.name === "token.id_token_present" && c.ok)) {
  console.error(
    "skip: ID-token/JWKS verification not run — the token response carried no usable id_token (token.id_token_present FAIL)",
  );
  finish();
}

// 5. Verify the ID token against the published JWKS — fully offline.
const jwks = await fetch(`${BASE_URL}/.well-known/jwks.json`).then((r) => r.json());
const [headerB64, payloadB64, signatureB64] = token.id_token.split(".");
const header = JSON.parse(Buffer.from(headerB64, "base64url").toString());
const payload = JSON.parse(Buffer.from(payloadB64, "base64url").toString());
const jwk = jwks.keys.find((k) => k.kid === header.kid);
check("token.kid_in_jwks", !!jwk, `kid=${header.kid}`);
const publicKey = crypto.createPublicKey({ key: jwk, format: "jwk" });
const signatureOK = crypto.verify(
  "RSA-SHA256",
  Buffer.from(`${headerB64}.${payloadB64}`),
  publicKey,
  Buffer.from(signatureB64, "base64url"),
);
check("token.signature_verifies", signatureOK);
check("token.iss", payload.iss === BASE_URL, `iss=${payload.iss}`);
check("token.aud", payload.aud === CLIENT_ID);
check("token.nonce_echoed", payload.nonce === nonce, "D6: nonce echoed into the ID token");
check(
  "token.tamper_rejected",
  !crypto.verify(
    "RSA-SHA256",
    Buffer.from(`${headerB64}.${payloadB64.slice(0, -4)}AAAA`),
    publicKey,
    Buffer.from(signatureB64, "base64url"),
  ),
  "a tampered token must not verify",
);
check("token.ttl_5min", payload.exp - payload.iat <= 300, `ttl=${payload.exp - payload.iat}s`);
check(
  "token.identity_claims",
  typeof payload.sub === "string" && typeof payload.email === "string",
  `sub/email present`,
);

finish();
