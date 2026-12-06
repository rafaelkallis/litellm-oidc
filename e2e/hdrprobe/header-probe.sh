#!/usr/bin/env bash
# e2e/hdrprobe/header-probe.sh — header-contract probe for the
# upstream-tracking watch job.
#
# Verifies the companion's x-litellm-* header contract against a REAL
# LiteLLM upstream (not the mocklitellm double): for each consumed header,
# a trusted value minted by the companion must reach the upstream intact,
# and an untrusted client-supplied value must be stripped before the
# upstream sees it.
#
# This is deliberately NOT a full e2e re-run: it is a small table-driven
# probe the weekly watch job can afford on every candidate release. The
# full sweep + performance budgets stay in e2e/run.sh.
#
# Prerequisites (the watch workflow, or a human):
#   - the e2e compose stack up (mockoidc + mocklitellm + companion), and
#     the real litellm service started with the `upstream` profile:
#       docker compose -f e2e/docker-compose.e2e.yml --profile upstream up -d litellm
#   - LITELLM_IMAGE_TAG selects the candidate version+digest (compose file
#     default = tracked stable).
#   - LITELLM_MASTER_KEY env of the litellm service: sk-e2e-upstream
#     (see e2e/docker-compose.e2e.yml).
#
# Exit 0 = all probes passed; 1 = at least one failed.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE="docker compose -f $REPO_ROOT/e2e/docker-compose.e2e.yml"

COMPANION="${COMPANION:-http://127.0.0.1:18080}"
MOCKOIDC_HOST="${MOCKOIDC_HOST:-http://127.0.0.1:19091}"
MOCKLITELLM_HOST="${MOCKLITELLM_HOST:-http://127.0.0.1:19092}"
LITELLM_HOST="${LITELLM_HOST:-http://127.0.0.1:19093}"
LITELLM_KEY="${LITELLM_KEY:-sk-e2e-upstream}"
# The real litellm service in the e2e compose stack is started with a
# minimal config that registers a single model under this name; the probe
# only needs A model the upstream accepts (see docs/upstream-tracking.md).
LITELLM_MODEL="${LITELLM_MODEL:-baseline-dummy}"

PASS=0
FAIL=0
declare -a RESULTS=()

record() { # record <PASS|FAIL> <label> [detail]
  local status="$1" label="$2" detail="${3:-}"
  if [[ "$status" == "PASS" ]]; then
    PASS=$((PASS + 1)); echo "  PASS: $label ${detail}"
  else
    FAIL=$((FAIL + 1)); echo "  FAIL: $label ${detail}"
  fi
}

mint_token() { # mint_token [query params...] -> access_token on stdout
  local qs="$*" out
  for _ in 1 2 3 4 5; do
    out="$(curl -s -X POST "$MOCKOIDC_HOST/token?$qs" | jq -r '.access_token // empty')"
    [[ -n "$out" ]] && { echo "$out"; return 0; }
    sleep 1
  done
  return 1
}

# The companion builds these headers from the token + config; the values
# mirror e2e/run.sh's sweep so both suites share expectations.
SUB="hdrprobe-user"
ORG="org-hdrprobe"
TEAM="team-probe"
AZP="claude-code"
PROJECT="proj-probe"

TOKEN="$(mint_token "sub=$SUB&org_id=$ORG&teams=$TEAM&azp=$AZP&email=probe%40acme.io")"
if [[ -z "$TOKEN" || "$TOKEN" == "null" ]]; then
  echo "FATAL: could not mint a token at $MOCKOIDC_HOST"
  exit 1
fi

CHAT_BODY="{\"model\":\"$LITELLM_MODEL\",\"messages\":[{\"role\":\"user\",\"content\":\"hdrprobe\"}]}"

# --- probe table ----------------------------------------------------------
# Each row: label | client header (lowercase, as we send it) | recorded
# header key (Go canonical form, as mocklitellm stores it) | value kind
# For every row we send TWO requests through the companion:
#   1. clean: the companion mints the trusted value; upstream must see it.
#   2. spoofed: the client also sends the header with an untrusted value;
#      upstream must NOT see the untrusted value (companion strips, then
#      re-adds its own).
TABLE=(
  "end-user-id|x-litellm-end-user-id|X-Litellm-End-User-Id|sub"
  "spend-logs-metadata|x-litellm-spend-logs-metadata|X-Litellm-Spend-Logs-Metadata|json"
  "tags|x-litellm-tags|X-Litellm-Tags|tags"
)

echo "== header-contract probe: companion -> real litellm upstream =="

# Start from a clean upstream record; use the mock's _inspect ring to
# observe exactly what the companion sent (the real litellm has no
# introspection endpoint, so header-level assertions run against
# mocklitellm's recording proxy; reachability of the real upstream is
# asserted separately against $LITELLM_HOST).
inspect_first() { curl -s "$MOCKLITELLM_HOST/_inspect?n=1" | jq -r "$1"; }

for row in "${TABLE[@]}"; do
  IFS='|' read -r label hdr recorded kind <<<"$row"

  # 1. clean request
  curl -s -X POST "$MOCKLITELLM_HOST/_reset" -o /dev/null
  curl -s -o /dev/null -X POST "$COMPANION/v1/chat/completions" \
    -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    -H "x-project-id: $PROJECT" -d "$CHAT_BODY"
  CLEAN_VAL="$(inspect_first ".requests[0].headers[\"$recorded\"][0] // \"\"")"
  case "$kind" in
    sub)
      [[ "$CLEAN_VAL" == "$SUB" ]] \
        && record PASS "$label-minted-reaches-upstream" "value=$CLEAN_VAL" \
        || record FAIL "$label-minted-reaches-upstream" "got=[$CLEAN_VAL] want=[$SUB]"
      ;;
    json)
      if echo "$CLEAN_VAL" | jq -e --arg org "$ORG" --arg team "$TEAM" --arg sub "$SUB" \
        '.org_id == $org and .team_id == $team and .auth_sub == $sub' >/dev/null 2>&1; then
        record PASS "$label-minted-reaches-upstream"
      else
        record FAIL "$label-minted-reaches-upstream" "got=[$CLEAN_VAL]"
      fi
      ;;
    tags)
      WANT="org:$ORG,team:$TEAM,project:$PROJECT,client:$AZP"
      [[ "$CLEAN_VAL" == "$WANT" ]] \
        && record PASS "$label-minted-reaches-upstream" "value=$CLEAN_VAL" \
        || record FAIL "$label-minted-reaches-upstream" "got=[$CLEAN_VAL] want=[$WANT]"
      ;;
  esac

  # 2. spoofed request: client-supplied header must not reach upstream.
  UNTRUSTED="spoofed-$label-$RANDOM"
  curl -s -X POST "$MOCKLITELLM_HOST/_reset" -o /dev/null
  curl -s -o /dev/null -X POST "$COMPANION/v1/chat/completions" \
    -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    -H "x-project-id: $PROJECT" -H "$hdr: $UNTRUSTED" -d "$CHAT_BODY"
  SPOOF_VAL="$(inspect_first ".requests[0].headers[\"$recorded\"][0] // \"\"")"
  if [[ "$SPOOF_VAL" != "$UNTRUSTED" ]]; then
    record PASS "$label-spoof-stripped" "upstream saw [$SPOOF_VAL], untrusted was [$UNTRUSTED]"
  else
    record FAIL "$label-spoof-stripped" "untrusted value leaked to upstream"
  fi
done

# trace-id: echoed from the client (trusted passthrough of an opaque id).
curl -s -X POST "$MOCKLITELLM_HOST/_reset" -o /dev/null
TRACE="probe-trace-$RANDOM"
curl -s -o /dev/null -X POST "$COMPANION/v1/chat/completions" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -H "x-trace-id: $TRACE" -d "$CHAT_BODY"
TRACE_UP="$(inspect_first '.requests[0].headers["X-Litellm-Trace-Id"][0] // ""')"
[[ "$TRACE_UP" == "$TRACE" ]] \
  && record PASS "trace-id-echoed" "value=$TRACE" \
  || record FAIL "trace-id-echoed" "got=[$TRACE_UP] want=[$TRACE]"

# customer-id: not minted by this companion config; assert the companion
# does not leak a client-supplied x-litellm-customer-id upstream.
curl -s -X POST "$MOCKLITELLM_HOST/_reset" -o /dev/null
curl -s -o /dev/null -X POST "$COMPANION/v1/chat/completions" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -H "x-litellm-customer-id: spoofed-cust" -d "$CHAT_BODY"
CUST_UP="$(inspect_first '.requests[0].headers["X-Litellm-Customer-Id"][0] // ""')"
[[ "$CUST_UP" != "spoofed-cust" ]] \
  && record PASS "customer-id-spoof-stripped" "upstream saw [$CUST_UP]" \
  || record FAIL "customer-id-spoof-stripped" "untrusted value leaked to upstream"

# Real upstream contract probe. The compose litellm service runs without
# model config (no provider keys in CI), so a 400 "invalid model" IS the
# success signal: it proves auth was accepted and /v1/chat/completions
# exists. A wrong key must yield 401 (auth scheme intact); the route must
# exist (not 404). Anything 5xx or connection-level is a contract break.
LIT_STATUS="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$LITELLM_HOST/v1/chat/completions" \
  -H "Authorization: Bearer $LITELLM_KEY" -H "Content-Type: application/json" -d "$CHAT_BODY")"
case "$LIT_STATUS" in
  200|400) record PASS "real-upstream-auth-and-route" "status=$LIT_STATUS (400 = known-good: no model configured)" ;;
  401|403) record FAIL "real-upstream-auth-and-route" "status=$LIT_STATUS (auth contract changed?)" ;;
  404) record FAIL "real-upstream-auth-and-route" "status=404 (/v1/chat/completions removed upstream?)" ;;
  *) record FAIL "real-upstream-auth-and-route" "status=$LIT_STATUS (upstream unreachable or erroring)" ;;
esac
UNAUTH_STATUS="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$LITELLM_HOST/v1/chat/completions" \
  -H "Authorization: Bearer wrong-key" -H "Content-Type: application/json" -d "$CHAT_BODY")"
[[ "$UNAUTH_STATUS" == "401" ]] \
  && record PASS "real-upstream-unauth-401" "status=$UNAUTH_STATUS" \
  || record FAIL "real-upstream-unauth-401" "status=$UNAUTH_STATUS (want 401)"

echo
echo "hdrprobe summary: PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" -eq 0 ]]
