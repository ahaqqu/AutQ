#!/usr/bin/env bash
# Hourly synthetic probe of PRODUCTION (§5, Rev 2 monitoring addition):
# detects an identity outage BETWEEN deploys, which a deploy-time smoke
# cannot. No login is performed — cookie-free, no secrets, no state:
#   1. discovery reachable + issuer pinned + RS256 advertised
#   2. JWKS served with a kid
#   3. an unauthenticated /authorize bounce carries the continue target
#
# The fixture pair must be a REGISTERED (client, redirect) pair — the exact
# redirect match (§4.9 item 2) allows no wildcards, and an unregistered
# client 400s before any bounce (found live: an earlier draft probed
# client_id=probe and failed 400 on the real server). The fixture values
# also satisfy the authorize validation floor (state ≥ 16 chars, a real
# S256 challenge — `openssl dgst` computes it; the verifier never travels).
#
# ON THE BOX this script runs as the vps-installed copy
# (/usr/local/sbin/autq-probe from ahaqqu/vps `autq/probe/autq-probe.sh`,
# scheduled by autq-probe.timer) — keep the two in step.
#
# Usage (from a laptop): ./scripts/smoke/probe.sh [base-url]

set -euo pipefail

BASE_URL=${1:-${AUTQ_PROBE_BASE_URL:-https://autq.ahaqqu.com}}
CLIENT_ID=${AUTQ_PROBE_CLIENT_ID:-smoke-probe}
STATE=probe-state-00000001
NONCE=probe-nonce-000000001
VERIFIER=probe-verifier-0000000000000000000000000000000000000000
CHALLENGE=$(printf '%s' "$VERIFIER" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
# The registered literal, percent-encoded for the query string:
# https://probe.invalid/cb — a nonexistent host on purpose: the
# unauthenticated bounce never redirects there.
REDIRECT_ENC=https%3A%2F%2Fprobe.invalid%2Fcb
fail() { echo "PROBE FAIL: $1" >&2; exit 1; }

discovery=$(curl -fsS --max-time 10 "$BASE_URL/.well-known/openid-configuration") \
  || fail "discovery unreachable"
echo "$discovery" | grep -q "\"issuer\":\"$BASE_URL\"" || fail "issuer mismatch"
echo "$discovery" | grep -q '"RS256"' || fail "RS256 not advertised"

jwks=$(curl -fsS --max-time 10 "$BASE_URL/.well-known/jwks.json") || fail "jwks unreachable"
echo "$jwks" | grep -q '"kid"' || fail "jwks has no kid"

authorize_redirect=$(curl -fsS --max-time 10 -o /dev/null -w '%{redirect_url}' \
  "$BASE_URL/authorize?response_type=code&client_id=$CLIENT_ID&redirect_uri=$REDIRECT_ENC&scope=openid&state=$STATE&nonce=$NONCE&code_challenge=$CHALLENGE&code_challenge_method=S256") \
  || fail "authorize unreachable"
echo "$authorize_redirect" | grep -q "continue=%2Fauthorize" \
  || fail "authorize did not bounce to /login with the request: $authorize_redirect"

echo "PROBE OK $(date -Iseconds) $BASE_URL"
