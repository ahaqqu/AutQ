#!/usr/bin/env bash
# Hourly synthetic login probe (§5, Rev 2 monitoring addition): detects an
# identity outage BETWEEN deploys. No login is performed — this checks the
# /authorize bounce against PRODUCTION from staging (cookie-free):
#   1. discovery reachable + issuer pinned
#   2. JWKS served with a kid
#   3. /authorize unauthenticated bounce carries the continue target
# Wire to a systemd timer/cron; alert on any check failing.
set -euo pipefail

BASE_URL=${AUTQ_PROBE_BASE_URL:-https://autq.ahaqqu.com}
fail() { echo "PROBE FAIL: $1" >&2; exit 1; }

discovery=$(curl -fsS --max-time 10 "$BASE_URL/.well-known/openid-configuration") \
  || fail "discovery unreachable"
echo "$discovery" | grep -q "\"issuer\":\"$BASE_URL\"" || fail "issuer mismatch"
echo "$discovery" | grep -q '"RS256"' || fail "RS256 not advertised"

jwks=$(curl -fsS --max-time 10 "$BASE_URL/.well-known/jwks.json") || fail "jwks unreachable"
echo "$jwks" | grep -q '"kid"' || fail "jwks has no kid"

authorize_redirect=$(curl -fsS --max-time 10 -o /dev/null -w '%{redirect_url}' \
  "$BASE_URL/authorize?response_type=code&client_id=probe&redirect_uri=https%3A%2F%2Fprobe.invalid%2Fcb&scope=openid&state=probe-state-00000001&nonce=probe-nonce-0000001&code_challenge=probechallenge0000000000000000000000000&code_challenge_method=S256") \
  || fail "authorize unreachable"
echo "$authorize_redirect" | grep -q "continue=%2Fauthorize" \
  || fail "authorize did not bounce to /login with the request: $authorize_redirect"

echo "PROBE OK $(date -Iseconds) $BASE_URL"
