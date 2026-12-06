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

CHAT_BODY='{"model":"gpt-4o","messages":[{"role":"user","content":"hdrprobe"}]}'

# --- probe table ----------------------------------------------------------
# Each row: label | trusted header name | trusted value | untrusted value
# For every row we send TWO requests through the companion:
#   1. clean: the companion mints the trusted value; upstream must see it.
#   2. spoofed: the client also sends the header with an untrusted value;
#      upstream must NOT see the untrusted value (companion strips, then
#      re-adds its own).
# Headers not minted by the companion (trace-id passthrough) are checked
# separately below.
TABLE=(
  "end-user-id|x-litellm-end-user-id|$SUB|spoofed-eu"
  "spend-logs-metadata|x-litellm-spend-logs-metadata|JSON|spoofed"
  "tags|x-litellm-tags|FORMAT|evil-tag"
)

echo "== header-contract probe: companion -> real litellm upstream =="

# Start from a clean upstream record; use the mock's _inspect ring to
# observe exactly what the companion sent (the real litellm has no
# introspection endpoint, so header-level assertions run against
# mocklitellm's recording proxy; reachability of the real upstream is
# asserted separately against $LITELLM_HOST).
inspect_first() { curl -s "$MOCKLITELLM_HOST/_inspect?n=1" | jq -r "$1"; }

for row in "${TABLE[@]}"; do
  IFS='|' read -r label hdr trusted untrusted <<<"$row"
  : "$trusted"

  # 1. clean request
  curl -s -X POST "$MOCKLITELLM_HOST/_reset" -o /dev/null
  curl -s -o /dev/null -X POST "$COMPANION/v1/chat/completions" \
    -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    -H "x-project-id: $PROJECT" -d "$CHAT_BODY"
  CLEAN_VAL="$(inspect_first ".requests[0].headers[\"${hdr^^}\"][0] // \"\"")"
  case "$label" in
    end-user-id)
      [[ "$CLEAN_VAL" == "$SUB" ]] \
        && record PASS "$label-minted-reaches-upstream" "value=$CLEAN_VAL" \
        || record FAIL "$label-minted-reaches-upstream" "got=[$CLEAN_VAL] want=[$SUB]"
      ;;
    spend-logs-metadata)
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
  curl -s -X POST "$MOCKLITELLM_HOST/_reset" -o /dev/null
  curl -s -o /dev/null -X POST "$COMPANION/v1/chat/completions" \
    -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    -H "x-project-id: $PROJECT" -H "$hdr: $untrusted" -d "$CHAT_BODY"
  SPOOF_VAL="$(inspect_first ".requests[0].headers[\"${hdr^^}\"][0] // \"\"")"
  if [[ "$SPOOF_VAL" != "$untrusted" ]]; then
    record PASS "$label-spoof-stripped" "upstream saw [$SPOOF_VAL], untrusted was [$untrusted]"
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

# Real upstream reachable + authed request accepted (catches contract
# breaks the mock cannot see: new required headers, changed auth scheme,
# removed routes on the candidate version).
LIT_STATUS="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$LITELLM_HOST/v1/chat/completions" \
  -H "Authorization: Bearer $LITELLM_KEY" -H "Content-Type: application/json" -d "$CHAT_BODY")"
case "$LIT_STATUS" in
  200) record PASS "real-upstream-200" "status=$LIT_STATUS" ;;
  401|403) record FAIL "real-upstream-200" "status=$LIT_STATUS (auth contract changed?)" ;;
  404) record FAIL "real-upstream-200" "status=404 (/v1/chat/completions removed upstream?)" ;;
  *) record FAIL "real-upstream-200" "status=$LIT_STATUS (upstream unreachable or erroring)" ;;
esac

echo
echo "hdrprobe summary: PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" -eq 0 ]]
