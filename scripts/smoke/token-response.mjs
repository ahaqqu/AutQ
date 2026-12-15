// Pure shape checks for the /token response (#52). The 2026-11-14 Gate 3 run
// passed 17/17 against a token response no standards-compliant relying party
// could consume (no `access_token`, no `token_type`; fixed in #49 → #50),
// because the only live check was `status === 200 && typeof id_token ===
// "string"`. These named checks make that regression class fail the gate
// with a tally that names what broke.
//
// Dependency-free on purpose: imported by smoke.mjs AND token-response.test.mjs,
// whose `node --test` run must work without node_modules.

const nonEmptyString = (v) => typeof v === "string" && v.length > 0;

// `token` is the parsed JSON body of the token endpoint response, `status`
// its HTTP status. Returns `{ name, ok, detail }` entries in smoke.mjs's
// `area.thing` check style. Details carry types and status codes only —
// never token values.
export const tokenResponseChecks = (token, status) => {
  const t = token ?? {};
  const idOK = nonEmptyString(t.id_token);
  const accessOK = nonEmptyString(t.access_token);
  const bearer = typeof t.token_type === "string" && t.token_type.toLowerCase() === "bearer";
  const expiresInOK = typeof t.expires_in === "number" && Number.isFinite(t.expires_in) && t.expires_in > 0;
  const scopeOK = typeof t.scope === "string";
  return [
    { name: "token.status_200", ok: status === 200, detail: `status=${status}` },
    {
      name: "token.id_token_present",
      ok: idOK,
      detail: idOK ? "non-empty string" : `absent or not a non-empty string (type=${typeof t.id_token})`,
    },
    {
      name: "token.access_token_present",
      ok: accessOK,
      detail: accessOK ? "non-empty string" : `absent or not a non-empty string (type=${typeof t.access_token})`,
    },
    {
      name: "token.token_type_bearer",
      ok: bearer,
      // Response metadata, not a secret — but bound the echo anyway.
      detail: `token_type=${typeof t.token_type === "string" ? t.token_type.slice(0, 32) : "absent"}`,
    },
    {
      name: "token.expires_in_positive",
      ok: expiresInOK,
      detail: `expires_in=${typeof t.expires_in === "number" ? t.expires_in : `non-number (type=${typeof t.expires_in})`}`,
    },
    { name: "token.scope_string", ok: scopeOK, detail: `scope type=${typeof t.scope}` },
  ];
};
