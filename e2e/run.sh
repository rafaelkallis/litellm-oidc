#!/usr/bin/env bash
# e2e/run.sh — end-to-end container verification + TC-NFR-01 performance
# budget check for litellm-oidc.
#
# Stages:
#   1. compose up --build (mockoidc + mocklitellm + companion from the repo
#      Dockerfile), wait for companion /readyz == 200.
#   2. Functional sweep: mint a token at mockoidc, POST through the
#      companion, assert on what mocklitellm recorded (service-key
#      Authorization, x-litellm-end-user-id, spend-logs metadata JSON, tags
#      header, trace-id echo); unauthenticated -> 401; blocked path -> 403.
#   3. TC-OBS-02: /healthz, /readyz, stop mockoidc -> /readyz still 200
#      (cached keys), restart mockoidc, scrape /metrics families.
#   4. TC-NFR-01: two loadgen runs (direct at mocklitellm vs through the
#      companion), report percentiles + companion RSS, assert budgets.
#   5. Tear down. Artifacts land in e2e/report/ (gitignored).
#
# Usage: bash e2e/run.sh [--keep] [--skip-loadgen]
#   --keep         leave the compose stack running after the run (default: down).
#   --skip-loadgen skip stage 4 (TC-NFR-01 160-RPS load budget); used by CI
#                  pull_request runs to keep the e2e job bounded (~10 min).
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
E2E_DIR="$REPO_ROOT/e2e"
REPORT_DIR="$E2E_DIR/report"
COMPOSE="docker compose -f $E2E_DIR/docker-compose.e2e.yml"
KEEP=0
SKIP_LOADGEN=0
for arg in "$@"; do
  case "$arg" in
    --keep) KEEP=1 ;;
    --skip-loadgen) SKIP_LOADGEN=1 ;;
    *) echo "unknown flag: $arg (supported: --keep, --skip-loadgen)"; exit 2 ;;
  esac
done

# Service key shared between the companion env and the sweep assertions.
SERVICE_KEY="e2e-service-key-secret"
# Fixed client claims minted by the sweep token (asserted in _inspect).
SWEEP_SUB="e2e-sweep-user"
SWEEP_ORG="org-acme"
SWEEP_TEAM="team-platform"
SWEEP_AZP="claude-code"

COMPANION="http://127.0.0.1:18080"
MOCKOIDC_HOST="http://127.0.0.1:19091"
MOCKLITELLM_HOST="http://127.0.0.1:19092"

PASS=0
FAIL=0
declare -a RESULTS=()

record() { # record <PASS|FAIL> <label> [detail]
  local status="$1" label="$2" detail="${3:-}"
  if [[ "$status" == "PASS" ]]; then
    PASS=$((PASS + 1)); RESULTS+=("PASS $label ${detail}")
    echo "  PASS: $label ${detail}"
  else
    FAIL=$((FAIL + 1)); RESULTS+=("FAIL $label ${detail}")
    echo "  FAIL: $label ${detail}"
  fi
}

section() { echo; echo "== $1 =="; }

# ---------------------------------------------------------------- helpers --

wait_readyz() {
  local url="$1" tries="${2:-60}"
  for _ in $(seq 1 "$tries"); do
    code="$(curl -s -o /dev/null -w '%{http_code}' "$url" 2>/dev/null || echo 000)"
    [[ "$code" == "200" ]] && return 0
    sleep 1
  done
  return 1
}

mint_token() { # mint_token [query params...] -> prints access_token
  local qs="$*"
  # Retry a few times: right after `compose start mockoidc` the container
  # may still be booting when the first mint lands.
  local out
  for _ in 1 2 3 4 5; do
    out="$(curl -s -X POST "$MOCKOIDC_HOST/token?$qs" | jq -r '.access_token // empty')"
    [[ -n "$out" ]] && { echo "$out"; return 0; }
    sleep 1
  done
  return 1
}

# Assert on the FIRST recorded request in mocklitellm's ring (n=1). The
# ring is reset right before each probe request, so index 0 is that probe.
# http.Header marshals as {name: [values...]}, so header accessors select
# the first element of the array.
inspect_first() { # inspect_first <jq filter>
  curl -s "$MOCKLITELLM_HOST/_inspect?n=1" | jq -r "$1"
}

# ------------------------------------------------------------------ stage 1 --

section "Stage 1: build and start the e2e compose stack"
cd "$REPO_ROOT"
$COMPOSE down --remove-orphans >/dev/null 2>&1 || true
mkdir -p "$REPORT_DIR"
if ! $COMPOSE up -d --build 2>&1 | tee "$REPORT_DIR/compose-up.log"; then
  echo "compose up failed; aborting"
  exit 1
fi

echo "waiting for companion /readyz ..."
if wait_readyz "$COMPANION/readyz" 90; then
  record PASS "readyz-200-after-startup"
else
  record FAIL "readyz-200-after-startup" "timed out"
  $COMPOSE logs companion > "$REPORT_DIR/companion-startup.log" 2>&1
  $COMPOSE down --remove-orphans >/dev/null 2>&1 || true
  exit 1
fi

# ---------------------------------------------------------------- stage 2 --

section "Stage 2: e2e functional sweep"

TOKEN="$(mint_token "sub=$SWEEP_SUB&org_id=$SWEEP_ORG&teams=$SWEEP_TEAM&azp=$SWEEP_AZP&email=sweep%40acme.io")"
if [[ -z "$TOKEN" || "$TOKEN" == "null" ]]; then
  record FAIL "mint-token"
  echo "cannot continue without a token; aborting"
  $COMPOSE down --remove-orphans >/dev/null 2>&1 || true
  exit 1
fi
record PASS "mint-token" "(${#TOKEN} chars)"

# Authenticated proxied request through the companion.
curl -s -o "$REPORT_DIR/sweep-response.json" -w '%{http_code}' \
  -X POST "$COMPANION/v1/chat/completions" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -H "x-project-id: proj-payments" \
  -H "x-trace-id: trace-e2e-abc-123" \
  -H "x-litellm-end-user-id: spoofed" \
  -H "x-litellm-tags: evil:tag" \
  -d '{"model":"gpt-4o","tags":["evil","custom:exp1"],"messages":[{"role":"user","content":"e2e sweep"}]}' \
  > "$REPORT_DIR/sweep-status.txt"
SWEEP_STATUS="$(cat "$REPORT_DIR/sweep-status.txt")"
[[ "$SWEEP_STATUS" == "200" ]] && record PASS "proxied-request-200" "status=$SWEEP_STATUS" \
  || record FAIL "proxied-request-200" "status=$SWEEP_STATUS"
if jq -e '.choices[0].message.content == "e2e ok"' "$REPORT_DIR/sweep-response.json" >/dev/null 2>&1; then
  record PASS "proxied-response-body"
else
  record FAIL "proxied-response-body" "$(head -c 200 "$REPORT_DIR/sweep-response.json")"
fi

# Assertions on what the mock upstream recorded (the request the companion
# actually sent).
ASSERT_OUT="$E2E_DIR/report/sweep-asserts.log"
: > "$ASSERT_OUT"

check_inspect() { # check_inspect <label> <jq-filter> <expected>
  local label="$1" filter="$2" expected="$3"
  local got
  got="$(curl -s "$MOCKLITELLM_HOST/_inspect?n=1" | jq -r "$filter")"
  if [[ "$got" == "$expected" ]]; then
    record PASS "$label"
  else
    record FAIL "$label" "got=[$got] want=[$expected]"
  fi
}

check_inspect "hdr-authorization-is-service-key" \
  '.requests[0].headers.Authorization[0]' "Bearer $SERVICE_KEY"
check_inspect "hdr-end-user-id" \
  '.requests[0].headers["X-Litellm-End-User-Id"][0]' "$SWEEP_SUB"
check_inspect "hdr-spoofed-end-user-id-stripped" \
  '.requests[0].headers["X-Litellm-End-User-Id"][0] | contains("spoofed") | not' "true"
check_inspect "hdr-tags-no-evil" \
  '.requests[0].headers["X-Litellm-Tags"][0] | contains("evil") | not' "true"
check_inspect "hdr-trace-id-echoed-upstream" \
  '.requests[0].headers["X-Litellm-Trace-Id"][0]' "trace-e2e-abc-123"

# Spend-logs metadata: valid JSON with the resolved identity fields.
METADATA="$(inspect_first '.requests[0].headers["X-Litellm-Spend-Logs-Metadata"][0]')"
if echo "$METADATA" | jq -e \
  --arg org "$SWEEP_ORG" --arg team "$SWEEP_TEAM" --arg sub "$SWEEP_SUB" --arg azp "$SWEEP_AZP" \
  '.org_id == $org and .team_id == $team and .auth_sub == $sub and .client_id == $azp and (.project_id | length > 0)' \
  >/dev/null 2>&1; then
  record PASS "hdr-spend-logs-metadata-json"
else
  record FAIL "hdr-spend-logs-metadata-json" "metadata=[$METADATA]"
fi

# Tags header matches the configured format with resolved values.
check_inspect "hdr-tags-format" \
  '.requests[0].headers["X-Litellm-Tags"][0]' \
  "org:$SWEEP_ORG,team:$SWEEP_TEAM,project:proj-payments,client:$SWEEP_AZP"

# Body tags merge: client tag "custom:exp1" kept (allowlisted prefix),
# "evil" dropped (merge_allowlisted with prefix custom:).
BODY_TAGS="$(inspect_first '.requests[0].body | fromjson | .tags | join(",")')"
if [[ "$BODY_TAGS" == "custom:exp1" ]]; then
  record PASS "body-tags-merge-allowlisted" "tags=[$BODY_TAGS]"
else
  record FAIL "body-tags-merge-allowlisted" "tags=[$BODY_TAGS] want=[custom:exp1]"
fi

# Project id resolved from the allowed header value.
check_inspect "mapping-project-from-header" \
  '.requests[0].headers["X-Litellm-Spend-Logs-Metadata"][0] | fromjson | .project_id' "proj-payments"

# Unauthenticated request -> 401, upstream not called.
curl -s -o "$REPORT_DIR/sweep-unauth.json" -w '%{http_code}' \
  -X POST "$COMPANION/v1/chat/completions" -d '{}' > "$REPORT_DIR/unauth-status.txt"
UNAUTH_STATUS="$(cat "$REPORT_DIR/unauth-status.txt")"
curl -s -X POST "$MOCKLITELLM_HOST/_reset" -o /dev/null
[[ "$UNAUTH_STATUS" == "401" ]] && record PASS "unauth-401" || record FAIL "unauth-401" "status=$UNAUTH_STATUS"
WWW_AUTH="$(curl -s -D - -o /dev/null -X POST "$COMPANION/v1/chat/completions" -d '{}' | tr -d '\r' | grep -i '^www-authenticate:' | awk '{print $2}')"
[[ "$WWW_AUTH" == "Bearer" ]] && record PASS "unauth-www-authenticate-bearer" || record FAIL "unauth-www-authenticate-bearer" "got=[$WWW_AUTH]"

# Blocked path -> 403 before reaching upstream.
BLOCKED_STATUS="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOKEN" "$COMPANION/ui")"
[[ "$BLOCKED_STATUS" == "403" ]] && record PASS "blocked-path-403" || record FAIL "blocked-path-403" "status=$BLOCKED_STATUS"

# ---------------------------------------------------------------- stage 3 --

section "Stage 3: TC-OBS-02 probes and metrics"

HEALTHZ="$(curl -s -o /dev/null -w '%{http_code}' "$COMPANION/healthz")"
[[ "$HEALTHZ" == "200" ]] && record PASS "healthz-200" || record FAIL "healthz-200" "status=$HEALTHZ"
READYZ="$(curl -s -o /dev/null -w '%{http_code}' "$COMPANION/readyz")"
[[ "$READYZ" == "200" ]] && record PASS "readyz-200" || record FAIL "readyz-200" "status=$READYZ"

# Stop the issuer: the companion must keep serving /readyz 200 from its
# cached JWKS keys (refresh failures never evict the cache).
$COMPOSE stop mockoidc >/dev/null 2>&1
sleep 3
READYZ_NO_OIDC="$(curl -s -o /dev/null -w '%{http_code}' "$COMPANION/readyz")"
if [[ "$READYZ_NO_OIDC" == "200" ]]; then
  record PASS "readyz-200-while-oidc-down" "(cached keys; JWKS refresh failing)"
else
  record FAIL "readyz-200-while-oidc-down" "status=$READYZ_NO_OIDC"
fi
# And the data plane too: an already-cached key validates without the issuer.
NOIDC_STATUS="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$COMPANION/v1/chat/completions" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"model":"gpt-4o","messages":[]}')"
[[ "$NOIDC_STATUS" == "200" ]] && record PASS "proxied-200-while-oidc-down" || record FAIL "proxied-200-while-oidc-down" "status=$NOIDC_STATUS"
$COMPOSE start mockoidc >/dev/null 2>&1
# Wait for the issuer itself to answer again (the companion's readyz is
# cached and stays 200 regardless, so it is not a readiness signal for
# mockoidc; stage 4 mints tokens against this host port).
if wait_readyz "$MOCKOIDC_HOST/_health" 30; then
  record PASS "mockoidc-restarted"
else
  record FAIL "mockoidc-restarted" "issuer did not come back"
fi
if wait_readyz "$COMPANION/readyz" 30; then
  record PASS "readyz-200-after-oidc-restart"
else
  record FAIL "readyz-200-after-oidc-restart"
fi

# /metrics: assert the key metric families are present.
METRICS="$(curl -s "$COMPANION/metrics" > "$REPORT_DIR/metrics.txt"; echo ok)"
for family in litellm_oidc_requests_total litellm_oidc_auth_failures_total \
              litellm_oidc_upstream_latency_seconds litellm_oidc_active_streams \
              litellm_oidc_ready; do
  if grep -q "^# HELP $family" "$REPORT_DIR/metrics.txt"; then
    record PASS "metrics-family-$family"
  else
    record FAIL "metrics-family-$family"
  fi
done
REQUESTS_TOTAL="$(grep '^litellm_oidc_requests_total{' "$REPORT_DIR/metrics.txt" | awk '{s+=$2} END {print s+0}')"
if awk "BEGIN{exit !($REQUESTS_TOTAL >= 1)}"; then
  record PASS "metrics-requests-total-counts" "sum=$REQUESTS_TOTAL"
else
  record FAIL "metrics-requests-total-counts" "sum=$REQUESTS_TOTAL"
fi

# ---------------------------------------------------------------- stage 4 --

section "Stage 4: TC-NFR-01 performance budget check"

# --skip-loadgen (CI pull_request runs): skip the timed load runs but keep
# everything before and after. The stage body below deliberately stays at
# top-level indentation: the budget report is a quoted heredoc fed to
# python3, which would reject uniformly re-indented code.
if [[ "$SKIP_LOADGEN" == "1" ]]; then
  echo "-- skipping loadgen stage (--skip-loadgen) --"
else
LOAD_ARGS=(--rps 160 --workers 8 --duration 25s --warmup 3s)
echo "load: ${LOAD_ARGS[*]} (fast JSON endpoint, token-authenticated)"

# Mint a fresh long-lived token for the load phase.
LOAD_TOKEN="$(mint_token "sub=load-user&org_id=org-load&ttl=1h")"
if [[ -z "$LOAD_TOKEN" || "$LOAD_TOKEN" == "null" ]]; then
  record FAIL "load-token-mint" "empty token; perf run would be invalid"
  LOAD_TOKEN=""
else
  record PASS "load-token-mint"
fi
AUTH="Bearer $LOAD_TOKEN"

# Smoke-test the load path before spending a minute on the timed runs: a
# 401 here (e.g. stale JWKS after the stage-3 restart) would invalidate the
# companion latency measurement.
if [[ -n "$LOAD_TOKEN" ]]; then
  SMOKE_STATUS="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$COMPANION/v1/chat/completions" \
    -H "Authorization: $AUTH" -H "Content-Type: application/json" -d '{"model":"gpt-4o","messages":[]}')"
  if [[ "$SMOKE_STATUS" == "200" ]]; then
    record PASS "load-path-smoke-200"
  else
    record FAIL "load-path-smoke-200" "status=$SMOKE_STATUS; companion perf numbers would measure 401 rejections"
  fi
fi

# Pre-build the loadgen image BEFORE the timed runs. On a cold cache
# `compose run` would otherwise build the image and print BuildKit progress
# to stdout, which `tee` used to capture into the JSON report (jq parse
# error: "Invalid numeric literal"). Building here keeps run A's stdout pure
# loadgen JSON.
echo "-- pre-build loadgen image --"
LOADGEN_READY=0
if $COMPOSE build loadgen >"$REPORT_DIR/loadgen-build.log" 2>&1; then
  record PASS "loadgen-build"
  LOADGEN_READY=1
else
  record FAIL "loadgen-build" "see $REPORT_DIR/loadgen-build.log"
fi

run_loadgen() { # run_loadgen <label> <url> <json-file>
  local label="$1" url="$2" out="$3"
  # stdout is the loadgen JSON; stderr (compose progress) goes to a log so
  # it can never contaminate the report. Only a short summary is echoed.
  if ! $COMPOSE run --rm loadgen "${LOAD_ARGS[@]}" -url "$url" -auth "$AUTH" \
       >"$out" 2>"${out%.json}.log"; then
    record FAIL "loadgen-$label" "loadgen exited non-zero (see ${out%.json}.log)"
    return 1
  fi
  # Fail fast on non-JSON output instead of letting the Python report crash
  # later with a JSONDecodeError.
  if ! jq -e . "$out" >/dev/null 2>&1; then
    record FAIL "loadgen-$label-json-valid" "not valid JSON (see ${out%.json}.log)"
    return 1
  fi
  record PASS "loadgen-$label-json-valid"
  echo "  $label: $(jq -r '"\(.requests) req, \(.errors) errors, \(.throughput_rps | floor) rps"' "$out")"
  return 0
}

BASE_JSON_OK=0
COMP_JSON_OK=0
echo "-- run A: direct to mocklitellm (baseline) --"
if [[ "$LOADGEN_READY" == "1" ]] && \
   run_loadgen baseline http://mocklitellm:9092/v1/chat/completions "$REPORT_DIR/load-baseline.json"; then
  BASE_JSON_OK=1
fi
echo "-- run B: through the companion --"
if [[ "$LOADGEN_READY" == "1" ]] && \
   run_loadgen companion http://companion:8080/v1/chat/completions "$REPORT_DIR/load-companion.json"; then
  COMP_JSON_OK=1
fi

# The overhead comparison is only meaningful if BOTH runs served 200s end
# to end; a 401/5xx run measures rejections, not proxy overhead.
if [[ "$BASE_JSON_OK" == "1" && "$COMP_JSON_OK" == "1" ]]; then
  B_STATUS_OK="$(jq '.statuses["200"] // 0' "$REPORT_DIR/load-baseline.json")"
  B_STATUS_BAD="$(jq '[.statuses | to_entries[] | select(.key != "200") | .value] | add // 0' "$REPORT_DIR/load-baseline.json")"
  C_STATUS_OK="$(jq '.statuses["200"] // 0' "$REPORT_DIR/load-companion.json")"
  C_STATUS_BAD="$(jq '[.statuses | to_entries[] | select(.key != "200") | .value] | add // 0' "$REPORT_DIR/load-companion.json")"
  if [[ "$B_STATUS_BAD" == "0" && "$C_STATUS_BAD" == "0" && "$B_STATUS_OK" -gt 0 && "$C_STATUS_OK" -gt 0 ]]; then
    record PASS "load-all-200" "baseline=$B_STATUS_OK companion=$C_STATUS_OK"
  else
    record FAIL "load-all-200" "baseline ok=$B_STATUS_OK bad=$B_STATUS_BAD; companion ok=$C_STATUS_OK bad=$C_STATUS_BAD"
  fi
else
  record FAIL "load-all-200" "loadgen report missing or invalid"
fi

RSS_LINE="$(docker stats --no-stream --format '{{.MemUsage}}' "$($COMPOSE ps -q companion)" 2>/dev/null || echo unknown)"
RSS_MIB="$(echo "$RSS_LINE" | grep -oE '^[0-9.]+[KMG]iB' | head -1)"
echo "companion RSS during/after load: $RSS_LINE"
echo "$RSS_LINE" > "$REPORT_DIR/companion-rss.txt"

# Derive overhead = companion percentiles minus baseline percentiles. The
# report always prints both BUDGET verdict lines, even when a loadgen report
# is missing/invalid, and exits non-zero on any budget violation.
python3 - "$REPORT_DIR/load-baseline.json" "$REPORT_DIR/load-companion.json" "$REPORT_DIR/companion-rss.txt" > "$REPORT_DIR/overhead.txt" 2> "$REPORT_DIR/overhead.err" <<'PYEOF'
import json, re, sys

def load(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        print(f"cannot parse {path}: {e}", file=sys.stderr)
        return None

def latency(d):
    return (d or {}).get("latency_ms") or {}

def fmt(v, spec=".2f"):
    return "n/a" if v is None else format(v, spec)

def summary(name, d):
    if d is None:
        print(f"{name}: unavailable (report missing or not JSON)")
        return
    lat = latency(d)
    print(f"{name}: {d.get('requests')} req, {d.get('errors')} errors, "
          f"{fmt(d.get('throughput_rps'), '.0f')} rps, "
          f"p50={fmt(lat.get('p50'))}ms p95={fmt(lat.get('p95'))}ms p99={fmt(lat.get('p99'))}ms")

base = load(sys.argv[1])
comp = load(sys.argv[2])
summary("baseline ", base)
summary("companion", comp)

if base is not None and comp is not None:
    bl, cl = latency(base), latency(comp)
    for p in ("p50", "p95", "p99"):
        if bl.get(p) is not None and cl.get(p) is not None:
            print(f"overhead {p}: {cl[p]-bl[p]:+.2f} ms")

try:
    rss_line = open(sys.argv[3]).read().strip()
except OSError:
    rss_line = ""
m = re.match(r"([0-9.]+)([KMGT])iB", rss_line)
rss_mib = None
if m:
    mult = {"K": 1/1024, "M": 1, "G": 1024, "T": 1024*1024}[m.group(2)]
    rss_mib = float(m.group(1)) * mult
    print(f"companion RSS: {rss_mib:.2f} MiB ({rss_line})")
else:
    print(f"companion RSS: unparseable ({rss_line!r})")

# Budget verdicts (targets from tests.md TC-NFR-01). Both lines always print.
failed = False
base_p99 = latency(base).get("p99") if base is not None else None
comp_p99 = latency(comp).get("p99") if comp is not None else None
if base_p99 is not None and comp_p99 is not None:
    ov = comp_p99 - base_p99
    ok = ov < 5
    print(f"BUDGET overhead-p99<5ms : {'PASS' if ok else 'FAIL'} ({ov:+.2f} ms)")
    failed = failed or not ok
else:
    print("BUDGET overhead-p99<5ms : FAIL (latency data missing)")
    failed = True

if rss_mib is not None:
    ok = rss_mib < 30
    print(f"BUDGET rss<30MiB        : {'PASS' if ok else 'FAIL'} ({rss_mib:.2f} MiB)")
    failed = failed or not ok
else:
    print(f"BUDGET rss<30MiB        : FAIL (unparseable: {rss_line!r})")
    failed = True

sys.exit(1 if failed else 0)
PYEOF
BUDGET_RC=$?
cat "$REPORT_DIR/overhead.txt"
if [[ "$BUDGET_RC" -ne 0 ]]; then
  record FAIL "nfr-budget" "violated or report unavailable (rc=$BUDGET_RC; see $REPORT_DIR/overhead.err)"
else
  record PASS "nfr-budget"
fi
fi # --skip-loadgen

# ---------------------------------------------------------------- teardown --

section "Stage 5: teardown"
$COMPOSE logs companion > "$REPORT_DIR/companion.log" 2>&1 || true
$COMPOSE logs mockoidc > "$REPORT_DIR/mockoidc.log" 2>&1 || true
$COMPOSE logs mocklitellm > "$REPORT_DIR/mocklitellm.log" 2>&1 || true
if [[ "$KEEP" != "1" ]]; then
  $COMPOSE down --remove-orphans >/dev/null 2>&1 || true
  echo "stack torn down (re-run with --keep to leave it up)"
fi

# ----------------------------------------------------------------- summary --

section "Summary"
echo "PASS: $PASS  FAIL: $FAIL"
for r in "${RESULTS[@]}"; do echo "  $r"; done

if [[ "$FAIL" -gt 0 ]]; then
  echo
  echo "e2e run had failures; artifacts in $REPORT_DIR"
  exit 1
fi
echo
echo "e2e run fully green; artifacts in $REPORT_DIR"
