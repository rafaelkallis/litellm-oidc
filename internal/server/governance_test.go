package server_test

// TC-HDR-07: optional governance/reliability headers are injected upstream
// exactly when enabled in config, and not at all otherwise. The config ->
// headers.Processor conversion is exercised end to end through the harness
// (which mirrors cmd/companion/main.go), including SIGHUP hot reload.

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rafaelkallis/litellm-oidc/internal/testutil"
)

// withGovernance inserts a governance block as the last child of the
// harness's headers section.
func withGovernance(block string) func(string) string {
	return func(y string) string {
		return strings.Replace(y,
			"  trace_id_header: \"x-litellm-trace-id\"\n",
			"  trace_id_header: \"x-litellm-trace-id\"\n"+block,
			1)
	}
}

const governanceEnabledBlock = `  governance:
    enabled: true
    message_redaction: true
    timeout: "300s"
    num_retries: 3
`

// governanceHeaders are the three headers asserted by TC-HDR-07.
var governanceHeaders = []string{
	"X-Litellm-Enable-Message-Redaction",
	"X-Litellm-Timeout",
	"X-Litellm-Num-Retries",
}

// governanceRequest issues one authenticated request and returns the single
// upstream request it produced.
func (h *harness) governanceRequest(t *testing.T) testutil.RecordedRequest {
	t.Helper()
	h.litellm.Reset()
	resp, err := h.authedRequest(http.MethodPost, "/v1/chat/completions", `{"model":"gpt-4o"}`, "application/json", nil)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	reqs := h.litellm.WaitForRequests(1, 2*time.Second)
	if len(reqs) != 1 {
		t.Fatalf("upstream received %d requests, want 1", len(reqs))
	}
	return reqs[0]
}

// TC-HDR-07 (enabled): the upstream request carries the configured governance
// headers; the timeout is normalized from a duration to LiteLLM seconds.
func TestTCHdr07GovernanceHeadersEnabled(t *testing.T) {
	h := newHarness(t, withGovernance(governanceEnabledBlock))
	h.waitReady()

	got := h.governanceRequest(t)
	for name, want := range map[string]string{
		"X-Litellm-Enable-Message-Redaction": "true",
		"X-Litellm-Timeout":                  "300",
		"X-Litellm-Num-Retries":              "3",
	} {
		if v := got.Header.Get(name); v != want {
			t.Errorf("upstream %s = %q, want %q", name, v, want)
		}
	}
}

// TC-HDR-07 (zero timeout): a normalized zero timeout ("0", "0s", "0.0") means
// "not configured", so no x-litellm-timeout header is emitted; a positive
// timeout is still normalized to LiteLLM seconds.
func TestTCHdr07GovernanceZeroTimeoutUnset(t *testing.T) {
	for _, timeout := range []string{"0", "0s", "0.0"} {
		t.Run("zero "+timeout, func(t *testing.T) {
			h := newHarness(t, withGovernance(`  governance:
    enabled: true
    timeout: "`+timeout+`"
`))
			h.waitReady()
			got := h.governanceRequest(t)
			if v := got.Header.Get("X-Litellm-Timeout"); v != "" {
				t.Errorf("upstream X-Litellm-Timeout = %q, want absent for zero timeout %q", v, timeout)
			}
		})
	}

	t.Run("positive 300s", func(t *testing.T) {
		h := newHarness(t, withGovernance(`  governance:
    enabled: true
    timeout: "300s"
`))
		h.waitReady()
		got := h.governanceRequest(t)
		if v := got.Header.Get("X-Litellm-Timeout"); v != "300" {
			t.Errorf("upstream X-Litellm-Timeout = %q, want %q", v, "300")
		}
	})
}

// TC-HDR-07 (disabled): the master switch wins over populated values, and an
// omitted governance block is off as well — no governance header is emitted.
func TestTCHdr07GovernanceHeadersDisabled(t *testing.T) {
	t.Run("explicit enabled false", func(t *testing.T) {
		h := newHarness(t, withGovernance(`  governance:
    enabled: false
    message_redaction: true
    timeout: "300s"
    num_retries: 3
`))
		h.waitReady()
		got := h.governanceRequest(t)
		for _, name := range governanceHeaders {
			if v := got.Header.Get(name); v != "" {
				t.Errorf("upstream %s = %q, want absent when governance disabled", name, v)
			}
		}
	})

	t.Run("omitted block", func(t *testing.T) {
		h := newHarness(t, nil)
		h.waitReady()
		got := h.governanceRequest(t)
		for _, name := range governanceHeaders {
			if v := got.Header.Get(name); v != "" {
				t.Errorf("upstream %s = %q, want absent by default", name, v)
			}
		}
	})
}

// TC-HDR-07: configured header-name overrides are used upstream, and the
// default names are not.
func TestTCHdr07GovernanceHeaderNameOverrides(t *testing.T) {
	h := newHarness(t, withGovernance(`  governance:
    enabled: true
    message_redaction: true
    timeout: "120s"
    num_retries: 2
    enable_message_redaction_header: "x-acme-redact"
    timeout_header: "x-acme-timeout"
    num_retries_header: "x-acme-retries"
`))
	h.waitReady()

	got := h.governanceRequest(t)
	for name, want := range map[string]string{
		"X-Acme-Redact":  "true",
		"X-Acme-Timeout": "120",
		"X-Acme-Retries": "2",
	} {
		if v := got.Header.Get(name); v != want {
			t.Errorf("upstream %s = %q, want %q", name, v, want)
		}
	}
	for _, name := range governanceHeaders {
		if v := got.Header.Get(name); v != "" {
			t.Errorf("default header %s = %q, want absent when overridden", name, v)
		}
	}
}

// TC-HDR-07 (hot reload): enabling governance via SIGHUP takes effect for
// subsequent requests while the last snapshot keeps serving in-flight ones.
func TestTCHdr07GovernanceHotReload(t *testing.T) {
	h := newHarness(t, nil)
	h.waitReady()
	w := startReloadWatcher(t, h, h.logs)
	w.mustContain(`trace_id_header: "x-litellm-trace-id"`)

	// Baseline: governance off.
	got := h.governanceRequest(t)
	for _, name := range governanceHeaders {
		if v := got.Header.Get(name); v != "" {
			t.Errorf("baseline upstream %s = %q, want absent", name, v)
		}
	}

	// Enable governance via a real SIGHUP reload.
	if err := w.reload(replace(
		`  trace_id_header: "x-litellm-trace-id"`,
		`  trace_id_header: "x-litellm-trace-id"`+"\n"+governanceEnabledBlock)); err != nil {
		t.Fatalf("SIGHUP reload failed: %v", err)
	}

	got = h.governanceRequest(t)
	for name, want := range map[string]string{
		"X-Litellm-Enable-Message-Redaction": "true",
		"X-Litellm-Timeout":                  "300",
		"X-Litellm-Num-Retries":              "3",
	} {
		if v := got.Header.Get(name); v != want {
			t.Errorf("post-reload upstream %s = %q, want %q", name, v, want)
		}
	}
}
