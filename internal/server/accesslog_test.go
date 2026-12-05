package server_test

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rafaelkallis/litellm-oidc/internal/testutil"
)

// The prompt body of the TC-OBS-01 request — must never appear in any log
// line.
const obs01Prompt = `SECRETPROMPT-TRANSLATE-THIS-TO-FRENCH-7f3a9c2b`

// TC-OBS-01 (end-to-end): a completed proxied request produces exactly one
// access-log line carrying trace_id, user_id, org_id, team_id, project_id,
// client_id, method, path, status, and latency — and none of the raw JWT,
// service API key, or prompt text appears anywhere in the logs.
func TestTCObs01AccessLogProxiedRequest(t *testing.T) {
	h := newHarness(t, nil)
	h.waitReady()

	resp, err := h.authedRequest(http.MethodPost, "/v1/chat/completions",
		`{"model":"gpt-4o","messages":[{"role":"user","content":"`+obs01Prompt+`"}]}`,
		"application/json", nil)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", resp.StatusCode, body)
	}

	// The access line is emitted at request end, which can land after the
	// client has read the last byte of the buffered response — wait for it.
	access := h.waitForAccessLines(1)
	if len(access) != 1 {
		t.Fatalf("got %d access lines, want exactly 1", len(access))
	}
	e := access[0]

	// method + path + status + all five identity fields + trace_id + latency.
	if v, _ := e.Field("method"); v != http.MethodPost {
		t.Errorf("method = %v, want POST", v)
	}
	if v, _ := e.Field("path"); v != "/v1/chat/completions" {
		t.Errorf("path = %v", v)
	}
	if v, ok := e.Field("status"); !ok || v.(float64) != 200 {
		t.Errorf("status = %v, want 200", v)
	}
	if v, _ := e.Field("user_id"); v != testSub {
		t.Errorf("user_id = %v, want %q", v, testSub)
	}
	for _, field := range []string{"org_id", "team_id", "project_id", "client_id"} {
		v, ok := e.Field(field)
		if !ok {
			t.Errorf("field %s missing from access line (schema must be stable)", field)
		} else if s, _ := v.(string); s == "" {
			t.Errorf("field %s is empty, want the resolved value", field)
		}
	}
	if v, _ := e.Field("org_id"); v != "org-acme" {
		t.Errorf("org_id = %v, want org-acme (resolved from the JWT)", v)
	}
	if v, _ := e.Field("client_id"); v != "claude-code" {
		t.Errorf("client_id = %v, want claude-code (resolved from azp)", v)
	}
	traceID, ok := e.Field("trace_id")
	if !ok || traceID == "" {
		t.Fatalf("trace_id missing or empty in access line")
	}
	// The trace id must be the same one echoed to the client and sent
	// upstream (TC-HDR-06 cross-check).
	if resp.Header.Get("X-Litellm-Trace-Id") != traceID {
		t.Errorf("response X-Litellm-Trace-Id = %q, access line trace_id = %q",
			resp.Header.Get("X-Litellm-Trace-Id"), traceID)
	}
	lat, ok := e.Field("latency_ms")
	if !ok {
		t.Fatal("latency_ms missing from access line")
	}
	if ms, _ := lat.(float64); ms <= 0 {
		t.Errorf("latency_ms = %v, want > 0", lat)
	}

	// Safety: no JWT, service key, or prompt text anywhere in the logs.
	h.logs.MustNotContainSensitive(t, h.mintToken(nil), testService, obs01Prompt)
}

// TC-OBS-01 (rejection): an unauthenticated request produces an access line
// with status 401 and an error reason, and the raw token attempt (or any
// secret) does not leak into the log.
func TestTCObs01AccessLogAuthFailure(t *testing.T) {
	h := newHarness(t, nil)
	h.waitReady()

	// A syntactically valid but wrongly-signed JWT: the rejection path
	// exercises ParseAndValidate, and the token must never be logged.
	badToken := h.oidcMock.MustMintTokenFor("", testutil.TokenOptions{
		Issuer:   "https://evil.example.com",
		Audience: []string{testAud},
		Subject:  "attacker",
	})
	req, err := http.NewRequest(http.MethodPost, h.srv.URL+"/v1/chat/completions",
		strings.NewReader(`{"messages":[]}`))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+badToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := h.srv.Client().Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}

	access := h.waitForAccessLines(1)
	if len(access) != 1 {
		t.Fatalf("got %d access lines for the rejected request, want 1", len(access))
	}
	e := access[0]
	if v, _ := e.Field("status"); v.(float64) != 401 {
		t.Errorf("status = %v, want 401", v)
	}
	reason, ok := e.Field("error")
	if !ok || reason == "" {
		t.Fatal("error reason missing from the 401 access line")
	}
	if v, _ := e.Field("method"); v != http.MethodPost {
		t.Errorf("method = %v, want POST", v)
	}
	if v, _ := e.Field("path"); v != "/v1/chat/completions" {
		t.Errorf("path = %v", v)
	}
	if v, _ := e.Field("user_id"); v != "" {
		t.Errorf("user_id = %v, want empty (auth never succeeded)", v)
	}
	// Latency still measured through the rejection path.
	if lat, _ := e.Field("latency_ms"); lat.(float64) <= 0 {
		t.Errorf("latency_ms = %v, want > 0", lat)
	}

	h.logs.MustNotContainSensitive(t, badToken, testService, obs01Prompt)
}

// TC-OBS-01 (documented decision): health and metrics endpoints do NOT
// produce access-log lines — they are scraped every few seconds by
// orchestrators and Prometheus and would drown the audit trail. A proxied
// request in the same session does log, proving the filter is selective.
func TestTCObs01HealthAndMetricsNotAccessLogged(t *testing.T) {
	h := newHarness(t, nil)
	h.waitReady()

	// Prime the filter with a logged request, so a missing access line is
	// not just "nothing captured yet".
	resp, err := h.authedRequest(http.MethodGet, "/v1/models", "", "", nil)
	if err != nil {
		t.Fatalf("models request: %v", err)
	}
	resp.Body.Close()

	for _, path := range []string{"/healthz", "/readyz", "/metrics"} {
		resp, err := http.Get(h.srv.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		resp.Body.Close()
	}

	// The proxied request in the same session logged exactly once, and no
	// access line names an infrastructure endpoint.
	entries := h.waitForAccessLines(1)
	for _, e := range entries {
		if v, _ := e.Field("path"); v == "/healthz" || v == "/readyz" || v == "/metrics" {
			t.Errorf("infrastructure endpoint %v was access-logged; health/metrics must not log", v)
		}
	}
	if len(entries) != 1 {
		t.Errorf("got %d access lines, want exactly 1 (the /v1/models request)", len(entries))
	}
}

// TC-OBS-01 (rejections of blocked paths log): a blocked-path request is
// rejected 403 before proxying and still produces an access line with a
// blocked-path reason.
func TestTCObs01AccessLogBlockedPath(t *testing.T) {
	h := newHarness(t, nil)
	h.waitReady()

	resp, err := h.authedRequest(http.MethodGet, "/ui/", "", "", nil)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}

	access := h.waitForAccessLines(1)
	if len(access) != 1 {
		t.Fatalf("got %d access lines for the blocked-path request, want 1", len(access))
	}
	e := access[0]
	if v, _ := e.Field("status"); v.(float64) != 403 {
		t.Errorf("status = %v, want 403", v)
	}
	if v, _ := e.Field("error"); v != "blocked_path" {
		t.Errorf("error reason = %v, want blocked_path", v)
	}
	if v, _ := e.Field("path"); v != "/ui/" {
		t.Errorf("path = %v, want /ui/", v)
	}
	// The blocked path still carries the resolved identity (auth succeeded).
	if v, _ := e.Field("user_id"); v != testSub {
		t.Errorf("user_id = %v, want %q", v, testSub)
	}

	h.logs.MustNotContainSensitive(t, h.mintToken(nil), testService)
}

// Streaming: an SSE request's access line is emitted after the stream
// completes, and its latency covers the whole stream (handler return =
// end of stream, the documented measurement point).
func TestTCObs01AccessLogStreamLatency(t *testing.T) {
	h := newHarness(t, nil)
	h.waitReady()

	h.litellm.SetResponse(testutil.ResponseBehavior{
		SSE:              []string{"one", "two", "three", "[DONE]"},
		SSETotalDuration: 500 * time.Millisecond,
	})
	defer h.litellm.SetResponse(testutil.ResponseBehavior{})

	resp, err := h.authedRequest(http.MethodPost, "/v1/chat/completions",
		`{"model":"gpt-4o","stream":true}`, "application/json", nil)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	access := h.waitForAccessLines(1)
	if len(access) != 1 {
		t.Fatalf("got %d access lines for the streamed request, want 1", len(access))
	}
	// The stream took >= 500ms upstream; the access line's latency must
	// reflect that (i.e. it covers the stream, not just pipeline setup).
	if ms, _ := access[0]["latency_ms"].(float64); ms < 400 {
		t.Errorf("latency_ms = %v, want >= 400 (latency must cover the full stream)", ms)
	}
}
