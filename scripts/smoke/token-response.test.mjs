// Browser-free proof for the Gate 3 token-response shape checks (#52).
// Imports ONLY the pure module and Node builtins, so `node --test` runs
// without node_modules (no Playwright, no install).
import test from "node:test";
import assert from "node:assert/strict";
import { tokenResponseChecks } from "./token-response.mjs";

// The shape #49/#50 now return: ID token + opaque bearer access token.
const CONFORMANT = {
  id_token: "header.payload.signature",
  access_token: "bXkgb3BhcXVlIGJlYXJlciB0b2tlbg",
  token_type: "Bearer",
  expires_in: 300,
  scope: "openid email profile",
};

test("a conformant token response passes every check", () => {
  const checks = tokenResponseChecks(CONFORMANT, 200);
  assert.equal(checks.length, 6);
  for (const c of checks) assert.equal(c.ok, true, `${c.name} must pass (${c.detail})`);
});

test("the pre-#50 shape fails, and the failure names access_token", () => {
  const checks = tokenResponseChecks(
    { id_token: "header.payload.signature", expires_in: 300, scope: "openid email profile" },
    200,
  );
  const failed = checks.filter((c) => !c.ok).map((c) => c.name);
  assert.ok(
    failed.includes("token.access_token_present"),
    `a failing check must name access_token; failed: ${failed.join(", ")}`,
  );
  assert.ok(failed.includes("token.token_type_bearer"), "no token_type must fail token_type_bearer");
  assert.deepEqual(
    checks.filter((c) => c.ok).map((c) => c.name),
    ["token.status_200", "token.id_token_present", "token.expires_in_positive", "token.scope_string"],
  );
});

test("a missing, non-string, or empty id_token fails only id_token_present", () => {
  // undefined-with-key exercises an explicit null/absent value; the destructured
  // copy exercises the key being missing entirely.
  const withoutKey = { ...CONFORMANT };
  delete withoutKey.id_token;
  for (const [label, body] of [
    ["missing key", withoutKey],
    ["null", { ...CONFORMANT, id_token: null }],
    ["number", { ...CONFORMANT, id_token: 42 }],
    ["empty string", { ...CONFORMANT, id_token: "" }],
  ]) {
    const checks = tokenResponseChecks(body, 200);
    const failed = checks.filter((c) => !c.ok).map((c) => c.name);
    assert.deepEqual(failed, ["token.id_token_present"], `id_token ${label} must fail only id_token_present`);
  }
});

test("a non-200 status fails only token.status_200", () => {
  const checks = tokenResponseChecks(CONFORMANT, 400);
  const failed = checks.filter((c) => !c.ok).map((c) => c.name);
  assert.deepEqual(failed, ["token.status_200"]);
});

test("a null token body yields six checks without throwing", () => {
  const checks = tokenResponseChecks(undefined, 200);
  assert.equal(checks.length, 6);
});

test("token_type is matched case-insensitively", () => {
  for (const token_type of ["bearer", "BEARER", "Bearer"]) {
    const checks = tokenResponseChecks({ ...CONFORMANT, token_type }, 200);
    const type = checks.find((c) => c.name === "token.token_type_bearer");
    assert.equal(type.ok, true, `token_type=${token_type} must pass`);
  }
});

test("expires_in as a string fails the positive-number check", () => {
  const checks = tokenResponseChecks({ ...CONFORMANT, expires_in: "300" }, 200);
  const expiresIn = checks.find((c) => c.name === "token.expires_in_positive");
  assert.equal(expiresIn.ok, false, "a string expires_in must fail");
  assert.ok(checks.filter((c) => !c.ok).every((c) => c.name === "token.expires_in_positive"));
});
