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
//   - SMOKE_GOOGLE_EMAIL / SMOKE_GOOGLE_PASSWORD: a DEDICATED staging Google
//     account (never production credentials — D8)
//
// Usage:
//   node smoke.mjs [--base-url https://autq-staging.ahaqqu.com]

import http from "node:http";
import crypto from "node:crypto";
import { chromium } from "playwright";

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

if (!GOOGLE_EMAIL || !GOOGLE_PASSWORD) {
  console.error("SMOKE_GOOGLE_EMAIL / SMOKE_GOOGLE_PASSWORD required (staging-only account, never production)");
  process.exit(2);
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

const browser = await chromium.launch({ headless: HEADLESS });
const context = await browser.newContext();
const page = await context.newPage();
try {
  await page.goto(authorizeUrl.toString(), { waitUntil: "networkidle" });

  // AutQ /login: click the Google button (bilingual — match by role/text).
  const googleButton = page.locator('a.button[href*="/login/google"]');
  await googleButton.waitFor({ timeout: 15_000 });
  check("autq.login_page_rendered", true, await page.title());
  await googleButton.click();

  // Google staging login (selectors are Google's stable ids; adjust for
  // interstitials). The identifier field is type="text" id="identifierId"
  // these days, and Google plants a hidden type="password" decoy
  // (hiddenPassword) before the real one — id selectors are the only
  // stable handle (found live in the staging Gate 3 run, 2026-11).
  await page.waitForURL(/accounts\.google\.com/, { timeout: 30_000 });
  check("google.reached", true);
  await page.fill("#identifierId", GOOGLE_EMAIL);
  await page.keyboard.press("Enter");
  await page.fill("#password", GOOGLE_PASSWORD, { timeout: 30_000 });
  await page.keyboard.press("Enter");
  await page.waitForURL((u) => !String(u).includes("accounts.google.com"), { timeout: 60_000 });
} finally {
  // The callback may race the waitForURL; give it a beat before teardown.
  await page.waitForTimeout(500);
  await browser.close();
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
check("token.exchange", tokenResponse.status === 200 && typeof token.id_token === "string", `status=${tokenResponse.status}`);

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

server.close();
let failed = 0;
for (const c of checks) if (!c.ok) failed += 1;
console.log("---");
console.log(`${checks.length} checks, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
