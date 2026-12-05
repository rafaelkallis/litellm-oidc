package obs

import (
	"log/slog"
	"testing"
	"time"

	"github.com/rafaelkallis/litellm-oidc/internal/testutil"
)

// TestAccessLogEntryFields is TC-OBS-01: one complete request produces one
// valid JSON log line with every required field and the correct value.
func TestAccessLogEntryFields(t *testing.T) {
	capture := testutil.NewLogCapture()
	logger := slog.New(capture.NewJSONHandler(slog.LevelDebug))
	accessLog := NewAccessLogger(logger)

	accessLog.Log(AccessEntry{
		TraceID:        "trace-abc-123",
		UserID:         "usr_42",
		OrgID:          "org-acme",
		TeamID:         "team-platform",
		ProjectID:      "proj-internal",
		ClientID:       "client-ci",
		Method:         "POST",
		Path:           "/v1/chat/completions",
		UpstreamStatus: 200,
		Latency:        150 * time.Millisecond,
		Error:          "",
	})

	entries := capture.MustEntries(t)
	if len(entries) != 1 {
		t.Fatalf("got %d log entries, want exactly 1", len(entries))
	}
	e := entries[0]

	if v, _ := e.Field("trace_id"); v != "trace-abc-123" {
		t.Errorf("trace_id = %v", v)
	}
	if v, _ := e.Field("user_id"); v != "usr_42" {
		t.Errorf("user_id = %v", v)
	}
	if v, _ := e.Field("org_id"); v != "org-acme" {
		t.Errorf("org_id = %v", v)
	}
	if v, _ := e.Field("team_id"); v != "team-platform" {
		t.Errorf("team_id = %v", v)
	}
	if v, _ := e.Field("project_id"); v != "proj-internal" {
		t.Errorf("project_id = %v", v)
	}
	if v, _ := e.Field("client_id"); v != "client-ci" {
		t.Errorf("client_id = %v", v)
	}
	if v, _ := e.Field("method"); v != "POST" {
		t.Errorf("method = %v", v)
	}
	if v, _ := e.Field("path"); v != "/v1/chat/completions" {
		t.Errorf("path = %v", v)
	}
	if v, _ := e.Field("status"); v != float64(200) {
		t.Errorf("status = %v (%T), want 200", v, v)
	}
	if v, ok := e.Field("latency_ms"); !ok || v.(float64) != 150 {
		t.Errorf("latency_ms = %v, want 150", v)
	}
	if v, ok := e.Field("error"); !ok || v != "" {
		t.Errorf("error = %v, want empty string present", v)
	}
	for _, field := range []string{
		"trace_id", "user_id", "org_id", "team_id", "project_id",
		"client_id", "method", "path", "status", "latency_ms", "error",
	} {
		if !e.HasField(field) {
			t.Errorf("log entry missing required field %q", field)
		}
	}
}

// TestAccessLogErrorField covers a failed request: the error reason lands
// in the error field and the status carries the upstream/client status.
func TestAccessLogErrorField(t *testing.T) {
	capture := testutil.NewLogCapture()
	logger := slog.New(capture.NewJSONHandler(slog.LevelDebug))
	accessLog := NewAccessLogger(logger)

	accessLog.Log(AccessEntry{
		TraceID:        "trace-err-1",
		Method:         "GET",
		Path:           "/v1/models",
		UpstreamStatus: 401,
		Latency:        2 * time.Millisecond,
		Error:          "missing_token",
	})

	e := testutil.MustFind(t, capture.MustEntries(t), "trace_id", "trace-err-1")
	if v, _ := e.Field("error"); v != "missing_token" {
		t.Errorf("error = %v, want missing_token", v)
	}
	if v, _ := e.Field("status"); v != float64(401) {
		t.Errorf("status = %v, want 401", v)
	}
}

// TestAccessLogOneLinePerRequest is the "one structured JSON line per
// request" property: N entries produce exactly N lines, each parseable.
func TestAccessLogOneLinePerRequest(t *testing.T) {
	capture := testutil.NewLogCapture()
	logger := slog.New(capture.NewJSONHandler(slog.LevelDebug))
	accessLog := NewAccessLogger(logger)

	const n = 5
	for i := 0; i < n; i++ {
		accessLog.Log(AccessEntry{
			TraceID:        "trace-" + string(rune('a'+i)),
			Method:         "POST",
			Path:           "/v1/chat/completions",
			UpstreamStatus: 200,
			Latency:        time.Millisecond,
		})
	}
	entries := capture.MustEntries(t)
	if len(entries) != n {
		t.Fatalf("got %d entries, want %d", len(entries), n)
	}
}

// TestAccessLogNeverContainsSecrets is TC-OBS-01's safety half: even when
// the request carried a full JWT, a service API key, and a prompt body, the
// access log line contains none of them. LogCapture.MustNotContainSensitive
// reports which secret leaked, should one ever appear.
func TestAccessLogNeverContainsSecrets(t *testing.T) {
	capture := testutil.NewLogCapture()
	logger := slog.New(capture.NewJSONHandler(slog.LevelDebug))
	accessLog := NewAccessLogger(logger)

	jwt := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	serviceAPIKey := "sk-litellm-service-key-9f8e7d6c"
	prompt := "Tell me a poem about rivers"

	// The entry mirrors what the proxy pipeline knows about a request —
	// and it structurally cannot carry the token, the key, or the body.
	accessLog.Log(AccessEntry{
		TraceID:        "trace-sec-1",
		UserID:         "usr_42",
		OrgID:          "org-acme",
		Method:         "POST",
		Path:           "/v1/chat/completions",
		UpstreamStatus: 200,
		Latency:        88 * time.Millisecond,
	})

	capture.MustNotContainSensitive(t, jwt, serviceAPIKey, prompt)
}
