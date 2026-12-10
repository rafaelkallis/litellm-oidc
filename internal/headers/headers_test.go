package headers

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"
)

const (
	serviceKey = "sk-test-service-key-0123456789abcdef"
	clientJWT  = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1LTQyIn0.client-signature"
)

func newProcessor(t *testing.T, mutate func(*Options)) *Processor {
	t.Helper()
	opts := DefaultOptions()
	if mutate != nil {
		mutate(&opts)
	}
	return New(opts, serviceKey, nil)
}

func requestWith(headers map[string]string) *http.Request {
	r := &http.Request{Header: http.Header{}}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	return r
}

func fullIdentity() Identity {
	return Identity{
		UserID:    "u-42",
		Email:     "u-42@example.com",
		AuthSub:   "auth-sub-u-42",
		OrgID:     "org-alpha",
		TeamID:    "team-beta",
		ProjectID: "proj-gamma",
		ClientID:  "client-delta",
	}
}

func TestStripPhaseRemovesSpoofedLiteLLMHeaders(t *testing.T) {
	p := newProcessor(t, nil)
	r := requestWith(map[string]string{
		"X-LiteLLM-End-User-Id":         "spoofed",
		"x-litellm-tags":                "evil:tag",
		"X-Litellm-Spend-Logs-Metadata": `{"org_id":"hack"}`,
		"X-LiteLLM-Trace-Id":            "spoofed-trace",
		"X-LiteLLM-Enable-Redaction":    "true",
		"X-Content-Type-Options":        "nosniff",
		"Authorization":                 "Bearer " + clientJWT,
	})
	p.StripPhase(r)

	for name, want := range map[string]string{
		"X-LiteLLM-End-User-Id":         "",
		"X-Litellm-Tags":                "",
		"X-Litellm-Spend-Logs-Metadata": "",
		"X-Litellm-Trace-Id":            "",
		"X-Litellm-Enable-Redaction":    "",
		"X-Content-Type-Options":        "nosniff",
	} {
		if got := r.Header.Get(name); got != want {
			t.Errorf("header %s after strip = %q, want %q", name, got, want)
		}
	}
}

func TestStripPhaseCaseInsensitiveLowercaseCanonicalForm(t *testing.T) {
	p := newProcessor(t, nil)
	// http.Header.Set canonicalizes to "X-Litellm-Tags"; inject the
	// lowercase variant directly to exercise the raw map key path.
	r := &http.Request{Header: http.Header{}}
	r.Header["x-litellm-tags"] = []string{"evil:tag"}
	r.Header["X-LiteLLM-Tags"] = []string{"also-evil"}
	p.StripPhase(r)

	if got := r.Header.Get("X-Litellm-Tags"); got != "" {
		t.Errorf("lowercase x-litellm-tags survived strip: %q", got)
	}
	if got := r.Header.Get("X-LiteLLM-Tags"); got != "" {
		t.Errorf("canonical X-LiteLLM-Tags survived strip: %q", got)
	}
}

func TestStripPhaseCustomPrefixes(t *testing.T) {
	p := newProcessor(t, func(o *Options) {
		o.StripPrefixes = []string{"x-litellm-", "x-forwarded-user", "x-internal-"}
	})
	r := requestWith(map[string]string{
		"X-Forwarded-User": "admin",
		"X-Internal-Role":  "root",
		"X-Keep-Me":        "yes",
	})
	p.StripPhase(r)

	if got := r.Header.Get("X-Forwarded-User"); got != "" {
		t.Errorf("custom prefix x-forwarded-user not stripped: %q", got)
	}
	if got := r.Header.Get("X-Internal-Role"); got != "" {
		t.Errorf("custom prefix x-internal-role not stripped: %q", got)
	}
	if got := r.Header.Get("X-Keep-Me"); got != "yes" {
		t.Errorf("unrelated header was stripped: %q", got)
	}
}

func TestInjectPhaseReplacesAuthorization(t *testing.T) {
	p := newProcessor(t, nil)
	header := http.Header{}
	header.Set("Authorization", "Bearer "+clientJWT)
	p.InjectPhase(header, fullIdentity())

	want := "Bearer " + serviceKey
	if got := header.Get("Authorization"); got != want {
		t.Errorf("Authorization = %q, want %q", got, want)
	}
	if got := header.Get("Authorization"); strings.Contains(got, clientJWT) {
		t.Errorf("client JWT leaked into Authorization: %q", got)
	}
	if n := len(header.Values("Authorization")); n != 1 {
		t.Errorf("Authorization set %d times, want exactly 1", n)
	}
}

func TestInjectPhaseEndUserID(t *testing.T) {
	p := newProcessor(t, nil)
	header := http.Header{}
	p.InjectPhase(header, fullIdentity())

	if got := header.Get("X-Litellm-End-User-Id"); got != "u-42" {
		t.Errorf("end-user-id = %q, want %q", got, "u-42")
	}
}

func TestInjectPhaseMetadataValidCompactJSON(t *testing.T) {
	p := newProcessor(t, nil)
	header := http.Header{}
	p.InjectPhase(header, fullIdentity())

	raw := header.Get("X-Litellm-Spend-Logs-Metadata")
	if raw == "" {
		t.Fatal("metadata header empty")
	}
	if strings.Contains(raw, " ") {
		t.Errorf("metadata JSON is not compact: %q", raw)
	}
	var decoded map[string]string
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		t.Fatalf("metadata not valid JSON: %v (%q)", err, raw)
	}
	want := map[string]string{
		"org_id":     "org-alpha",
		"team_id":    "team-beta",
		"project_id": "proj-gamma",
		"client_id":  "client-delta",
		"auth_sub":   "auth-sub-u-42",
		"email":      "u-42@example.com",
	}
	for k, v := range want {
		if decoded[k] != v {
			t.Errorf("metadata[%s] = %q, want %q", k, decoded[k], v)
		}
	}
	// Empty identity values are included as empty strings, per spec.
	header2 := http.Header{}
	p.InjectPhase(header2, Identity{UserID: "u-42"})
	raw2 := header2.Get("X-Litellm-Spend-Logs-Metadata")
	var decoded2 map[string]string
	if err := json.Unmarshal([]byte(raw2), &decoded2); err != nil {
		t.Fatalf("metadata for empty identity not valid JSON: %v", err)
	}
	for _, k := range []string{"org_id", "team_id", "project_id", "client_id", "auth_sub", "email"} {
		v, ok := decoded2[k]
		if !ok {
			t.Errorf("metadata missing key %q for empty identity", k)
		} else if v != "" {
			t.Errorf("metadata[%q] = %q, want empty string", k, v)
		}
	}
}

func TestInjectPhaseMetadataKeyOrder(t *testing.T) {
	p := newProcessor(t, nil)
	header := http.Header{}
	p.InjectPhase(header, fullIdentity())
	raw := header.Get("X-Litellm-Spend-Logs-Metadata")

	wantOrder := []string{"org_id", "team_id", "project_id", "client_id", "auth_sub", "email"}
	pos := 0
	for _, key := range wantOrder {
		idx := strings.Index(raw[pos:], `"`+key+`":`)
		if idx < 0 {
			t.Fatalf("key %q not found in order within %q", key, raw)
		}
		pos += idx
	}
}

func TestInjectPhaseTagsMatchesConfiguredFormat(t *testing.T) {
	p := newProcessor(t, nil)
	header := http.Header{}
	p.InjectPhase(header, fullIdentity())

	want := "org:org-alpha,team:team-beta,project:proj-gamma,client:client-delta"
	if got := header.Get("X-Litellm-Tags"); got != want {
		t.Errorf("tags = %q, want %q", got, want)
	}
}

func TestInjectPhaseTagsCustomFormatAndOrder(t *testing.T) {
	p := newProcessor(t, func(o *Options) {
		o.TagFormat = []string{"client:{client_id}", "team:{team_id}", "tenant:{org_id}"}
	})
	header := http.Header{}
	p.InjectPhase(header, fullIdentity())

	want := "client:client-delta,team:team-beta,tenant:org-alpha"
	if got := header.Get("X-Litellm-Tags"); got != want {
		t.Errorf("tags = %q, want %q", got, want)
	}
}

func TestTraceIDCaseAPreservedAndEchoed(t *testing.T) {
	p := newProcessor(t, nil)
	r := requestWith(map[string]string{"X-Trace-Id": "trace-abc-123"})
	p.StripPhase(r)
	traceID := p.ResolveTraceID(r.Header)

	if traceID != "trace-abc-123" {
		t.Errorf("incoming x-trace-id not preserved: got %q", traceID)
	}
	// Upstream header carries the same id (set by the caller).
	upstream := http.Header{}
	upstream.Set(p.opts.TraceIDHeader, traceID)
	// Response echo.
	resp := http.Header{}
	p.ResponsePhase(resp, traceID)
	if got := resp.Get("X-Litellm-Trace-Id"); got != "trace-abc-123" {
		t.Errorf("response trace id = %q, want %q", got, "trace-abc-123")
	}
}

func TestTraceIDCaseBGeneratedAndEchoed(t *testing.T) {
	p := newProcessor(t, nil)
	r := requestWith(map[string]string{})
	p.StripPhase(r)
	traceID := p.ResolveTraceID(r.Header)

	if traceID == "" {
		t.Fatal("generated trace id is empty")
	}
	if len(traceID) != 36 || strings.Count(traceID, "-") != 4 {
		t.Errorf("generated trace id is not a UUIDv4 shape: %q", traceID)
	}
	resp := http.Header{}
	p.ResponsePhase(resp, traceID)
	if got := resp.Get("X-Litellm-Trace-Id"); got != traceID {
		t.Errorf("response trace id = %q, want %q", got, traceID)
	}
}

func TestTraceIDRequestIDFallback(t *testing.T) {
	p := newProcessor(t, nil)
	r := requestWith(map[string]string{"X-Request-Id": "req-77"})
	if got := p.ResolveTraceID(r.Header); got != "req-77" {
		t.Errorf("x-request-id not honored: %q", got)
	}
}

func TestTraceIDPrecedenceTraceIDOverRequestID(t *testing.T) {
	p := newProcessor(t, nil)
	r := requestWith(map[string]string{
		"X-Trace-Id":   "from-trace",
		"X-Request-Id": "from-request",
	})
	if got := p.ResolveTraceID(r.Header); got != "from-trace" {
		t.Errorf("precedence broken: %q", got)
	}
}

func TestTraceIDTraceparentParsing(t *testing.T) {
	p := newProcessor(t, nil)
	tp := "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
	r := requestWith(map[string]string{"Traceparent": tp})
	got := p.ResolveTraceID(r.Header)
	if got != "0af7651916cd43dd8448eb211c80319c" {
		t.Errorf("traceparent trace id = %q, want 32-hex trace-id", got)
	}
}

func TestTraceIDTraceparentInvalidRejected(t *testing.T) {
	p := newProcessor(t, nil)
	for name, tp := range map[string]string{
		"wrong version":  "ff-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
		"short trace id": "00-0af7651916cd43dd-b7ad6b7169203331-01",
		"non-hex":        "00-zzaf7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
		"all zero":       "00-00000000000000000000000000000000-b7ad6b7169203331-01",
		"too few parts":  "00-0af7651916cd43dd8448eb211c80319c",
	} {
		r := requestWith(map[string]string{"Traceparent": tp})
		got := p.ResolveTraceID(r.Header)
		if len(got) != 36 || strings.Count(got, "-") != 4 {
			t.Errorf("%s: expected generated UUIDv4 fallback, got %q", name, got)
		}
	}
}

func TestTraceIDPrecedenceTraceIDOverTraceparent(t *testing.T) {
	p := newProcessor(t, nil)
	r := requestWith(map[string]string{
		"X-Trace-Id":  "plain-trace",
		"Traceparent": "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
	})
	if got := p.ResolveTraceID(r.Header); got != "plain-trace" {
		t.Errorf("x-trace-id should win over traceparent: %q", got)
	}
}

func TestTraceIDInvalidIncomingFallsBackToGenerated(t *testing.T) {
	p := newProcessor(t, nil)
	r := requestWith(map[string]string{"X-Trace-Id": "has, comma"})
	got := p.ResolveTraceID(r.Header)
	if got == "has, comma" || got == "" {
		t.Errorf("invalid trace id accepted: %q", got)
	}
	if len(got) != 36 {
		t.Errorf("expected UUIDv4 fallback, got %q", got)
	}
}

func TestTraceIDSizeGuard(t *testing.T) {
	p := newProcessor(t, nil)
	long := strings.Repeat("a", 300)
	r := requestWith(map[string]string{"X-Trace-Id": long})
	got := p.ResolveTraceID(r.Header)
	if got == long {
		t.Errorf("oversized trace id accepted")
	}
	if len(got) != 36 {
		t.Errorf("expected UUIDv4 fallback, got %q", got)
	}
}

func TestGovernanceHeadersPresentWhenConfigured(t *testing.T) {
	redact := true
	retries := 3
	p := newProcessor(t, func(o *Options) {
		o.Governance = Governance{
			EnableMessageRedaction: &redact,
			Timeout:                "30s",
			NumRetries:             &retries,
		}
	})
	header := http.Header{}
	p.InjectPhase(header, fullIdentity())

	if got := header.Get("X-Litellm-Enable-Message-Redaction"); got != "true" {
		t.Errorf("redaction header = %q, want %q", got, "true")
	}
	if got := header.Get("X-Litellm-Timeout"); got != "30s" {
		t.Errorf("timeout header = %q, want %q", got, "30s")
	}
	if got := header.Get("X-Litellm-Num-Retries"); got != "3" {
		t.Errorf("retries header = %q, want %q", got, "3")
	}
}

func TestGovernanceHeadersAbsentWhenNotConfigured(t *testing.T) {
	p := newProcessor(t, nil)
	header := http.Header{}
	p.InjectPhase(header, fullIdentity())

	for _, name := range []string{
		"X-Litellm-Enable-Message-Redaction",
		"X-Litellm-Timeout",
		"X-Litellm-Num-Retries",
	} {
		if got := header.Get(name); got != "" {
			t.Errorf("governance header %s set without configuration: %q", name, got)
		}
	}
}

func TestGovernanceHeaderNameOverrides(t *testing.T) {
	redact := false
	retries := 1
	p := newProcessor(t, func(o *Options) {
		o.EnableMessageRedactionHeader = "x-acme-redact"
		o.TimeoutHeader = "x-acme-timeout"
		o.NumRetriesHeader = "x-acme-retries"
		o.Governance = Governance{
			EnableMessageRedaction: &redact,
			Timeout:                "5s",
			NumRetries:             &retries,
		}
	})
	header := http.Header{}
	p.InjectPhase(header, fullIdentity())

	if got := header.Get("X-Acme-Redact"); got != "false" {
		t.Errorf("override redaction header = %q, want %q", got, "false")
	}
	if got := header.Get("X-Acme-Timeout"); got != "5s" {
		t.Errorf("override timeout header = %q, want %q", got, "5s")
	}
	if got := header.Get("X-Acme-Retries"); got != "1" {
		t.Errorf("override retries header = %q, want %q", got, "1")
	}
}

// TC-HDR-07: only the governance values that are configured are injected; a
// partially configured block must not emit the unset headers.
func TestGovernanceHeadersOnlyConfiguredOnesInjected(t *testing.T) {
	p := newProcessor(t, func(o *Options) {
		o.Governance = Governance{Timeout: "120"}
	})
	header := http.Header{}
	p.InjectPhase(header, fullIdentity())

	if got := header.Get("X-Litellm-Timeout"); got != "120" {
		t.Errorf("timeout header = %q, want %q", got, "120")
	}
	for _, name := range []string{
		"X-Litellm-Enable-Message-Redaction",
		"X-Litellm-Num-Retries",
	} {
		if got := header.Get(name); got != "" {
			t.Errorf("governance header %s set without configuration: %q", name, got)
		}
	}
}

func TestMetadataSizeGuardDropsEmailFirstThenAuthSub(t *testing.T) {
	// Build an identity whose full metadata exceeds 1900 bytes and
	// where dropping both email and auth_sub is required to fit (each
	// is ~2500 bytes; dropping email alone still leaves the payload
	// over the guard). The retained small values must survive.
	huge := strings.Repeat("x", 2500)
	p := newProcessor(t, nil)
	id := Identity{
		UserID:    "u-42",
		OrgID:     "org",
		TeamID:    "team",
		ProjectID: "proj",
		ClientID:  "client",
		AuthSub:   huge,
		Email:     huge,
	}
	header := http.Header{}
	p.InjectPhase(header, id)

	raw := header.Get("X-Litellm-Spend-Logs-Metadata")
	if len(raw) > defaultMetadataMaxBytes {
		t.Errorf("metadata %d bytes exceeds guard %d", len(raw), defaultMetadataMaxBytes)
	}
	var decoded map[string]string
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		t.Fatalf("guarded metadata not valid JSON: %v", err)
	}
	if decoded["email"] != "" {
		t.Errorf("email should have been dropped first, got len %d", len(decoded["email"]))
	}
	if decoded["auth_sub"] != "" {
		t.Errorf("auth_sub should have been dropped second, got len %d", len(decoded["auth_sub"]))
	}
	for k, v := range map[string]string{
		"org_id":     "org",
		"team_id":    "team",
		"project_id": "proj",
		"client_id":  "client",
	} {
		if decoded[k] != v {
			t.Errorf("metadata[%s] = %q, want %q", k, decoded[k], v)
		}
	}
}

func TestMetadataSizeGuardEmailDropSuffices(t *testing.T) {
	// Email alone is oversized; dropping it must bring the payload
	// under the guard and auth_sub must be kept.
	huge := strings.Repeat("y", 2500)
	p := newProcessor(t, nil)
	id := Identity{
		UserID:    "u-42",
		OrgID:     "org",
		TeamID:    "team-beta",
		ProjectID: "proj",
		ClientID:  "client",
		AuthSub:   "auth-sub-kept",
		Email:     huge,
	}
	header := http.Header{}
	p.InjectPhase(header, id)

	raw := header.Get("X-Litellm-Spend-Logs-Metadata")
	if len(raw) > defaultMetadataMaxBytes {
		t.Errorf("metadata %d bytes exceeds guard %d", len(raw), defaultMetadataMaxBytes)
	}
	var decoded map[string]string
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		t.Fatalf("guarded metadata not valid JSON: %v", err)
	}
	if decoded["email"] != "" {
		t.Errorf("email should have been dropped, got len %d", len(decoded["email"]))
	}
	if decoded["auth_sub"] != "auth-sub-kept" {
		t.Errorf("auth_sub should be kept when email drop suffices: %q", decoded["auth_sub"])
	}
	if decoded["team_id"] != "team-beta" {
		t.Errorf("team_id should be kept: %q", decoded["team_id"])
	}
}

func TestMetadataSizeGuardDropsTeamIDLast(t *testing.T) {
	huge := strings.Repeat("z", 2500)
	p := newProcessor(t, nil)
	id := Identity{
		UserID:    "u-42",
		OrgID:     "org",
		TeamID:    huge,
		ProjectID: "proj",
		ClientID:  "client",
		AuthSub:   huge,
		Email:     huge,
	}
	header := http.Header{}
	p.InjectPhase(header, id)

	raw := header.Get("X-Litellm-Spend-Logs-Metadata")
	var decoded map[string]string
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		t.Fatalf("guarded metadata not valid JSON: %v", err)
	}
	if decoded["email"] != "" || decoded["auth_sub"] != "" || decoded["team_id"] != "" {
		t.Errorf("expected email, auth_sub and team_id dropped: %v", decoded)
	}
	if decoded["org_id"] != "org" || decoded["project_id"] != "proj" || decoded["client_id"] != "client" {
		t.Errorf("core keys must survive the guard: %v", decoded)
	}
}

func TestServiceKeyNeverLogged(t *testing.T) {
	cap := &captureLogger{}
	p := New(DefaultOptions(), serviceKey, slog.New(cap))
	id := fullIdentity()

	r := requestWith(map[string]string{"X-LiteLLM-Tags": "evil:tag"})
	p.StripPhase(r)
	header := http.Header{}
	p.InjectPhase(header, id)
	p.ResolveTraceID(header)
	resp := http.Header{}
	p.ResponsePhase(resp, "t")

	for _, entry := range cap.entries {
		if strings.Contains(entry, serviceKey) {
			t.Errorf("service key leaked into log entry: %s", entry)
		}
	}
}
