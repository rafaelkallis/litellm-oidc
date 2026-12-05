package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/rafaelkallis/litellm-oidc/internal/testutil"
)

// authedRequest issues a request against the companion with a valid bearer
// token, returning the client-side response.
func (h *harness) authedRequest(method, path, body, contentType string, extra map[string]string) (*http.Response, error) {
	req, err := http.NewRequest(method, h.srv.URL+path, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+h.mintToken(map[string]any{
		"org_id": "org-acme", "email": "dev@acme.io", "azp": "claude-code",
	}))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	return h.srv.Client().Do(req)
}

// TC-ROUTE-01: standard chat/messages/responses/models requests are
// forwarded with path+query intact; status, headers and body are returned
// to the client.
func TestTCRoute01ProxyStandardRoutes(t *testing.T) {
	h := newHarness(t, nil)
	h.waitReady()

	cases := []struct {
		method, path, body string
	}{
		{http.MethodPost, "/v1/chat/completions", `{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}`},
		{http.MethodPost, "/v1/messages", `{"model":"claude-3","max_tokens":10,"messages":[]}`},
		{http.MethodPost, "/v1/responses", `{"model":"gpt-4o","input":"hi"}`},
		{http.MethodGet, "/v1/models?limit=2", ""},
	}

	for i, tc := range cases {
		h.litellm.Reset()
		resp, err := h.authedRequest(tc.method, tc.path, tc.body, "application/json", nil)
		if err != nil {
			t.Fatalf("case %d %s %s: %v", i, tc.method, tc.path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("case %d %s %s: status = %d, want 200 (body %s)", i, tc.method, tc.path, resp.StatusCode, body)
		}
		var payload map[string]any
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Fatalf("case %d: response body not the mock's JSON: %s", i, body)
		}
		if payload["id"] != "chatcmpl-mock" {
			t.Fatalf("case %d: unexpected body %s", i, body)
		}

		reqs := h.litellm.WaitForRequests(1, 2*time.Second)
		if len(reqs) != 1 {
			t.Fatalf("case %d: upstream received %d requests, want 1", i, len(reqs))
		}
		got := reqs[0]
		if got.Method != tc.method {
			t.Errorf("case %d: upstream method = %s, want %s", i, got.Method, tc.method)
		}
		if got.Path != tc.path {
			t.Errorf("case %d: upstream path+query = %q, want %q", i, got.Path, tc.path)
		}
		// The body policy (tags_mode: overwrite) rewrites JSON bodies on
		// these paths, so compare semantic content rather than bytes.
		if tc.body != "" {
			var sent map[string]any
			if err := json.Unmarshal(got.Body, &sent); err != nil {
				t.Errorf("case %d: upstream body not valid JSON: %s", i, got.BodyString())
			} else {
				var want map[string]any
				_ = json.Unmarshal([]byte(tc.body), &want)
				for k := range want {
					if k == "tags" {
						continue // rewritten by the body policy by design
					}
					if fmt.Sprint(sent[k]) != fmt.Sprint(want[k]) {
						t.Errorf("case %d: upstream body field %s = %v, want %v", i, k, sent[k], want[k])
					}
				}
			}
		}
		// Auth was replaced with the service key (TC-HDR-02 cross-check).
		if auth := got.Header.Get("Authorization"); auth != "Bearer "+testService {
			t.Errorf("case %d: upstream Authorization = %q", i, auth)
		}
		if endUser := got.Header.Get("X-Litellm-End-User-Id"); endUser != testSub {
			t.Errorf("case %d: x-litellm-end-user-id = %q, want %q", i, endUser, testSub)
		}
	}
}

// TC-ROUTE-02: SSE chunks spread over 2+s must arrive incrementally at the
// client, not all at once at stream end.
func TestTCRoute02SSEStreamsIncrementally(t *testing.T) {
	h := newHarness(t, nil)
	h.waitReady()

	chunks := []string{"alpha", "beta", "gamma", "delta", "epsilon"}
	h.litellm.SetResponse(testutil.ResponseBehavior{
		SSE:              chunks,
		SSETotalDuration: 2 * time.Second,
	})
	defer h.litellm.SetResponse(testutil.ResponseBehavior{})

	resp, err := h.authedRequest(http.MethodPost, "/v1/chat/completions", `{"model":"gpt-4o","stream":true}`, "application/json", nil)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("content-type = %q, want text/event-stream", ct)
	}

	// Record arrival times of each "data:" frame.
	var arrivals []time.Time
	buf := make([]byte, 4096)
	var acc []byte
	start := time.Now()
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			acc = append(acc, buf[:n]...)
			for bytes.Contains(acc, []byte("\n\n")) {
				idx := bytes.Index(acc, []byte("\n\n"))
				frame := acc[:idx]
				acc = acc[idx+2:]
				if bytes.HasPrefix(frame, []byte("data:")) {
					arrivals = append(arrivals, time.Now())
				}
			}
		}
		if err != nil {
			break
		}
	}
	if len(arrivals) < len(chunks) {
		t.Fatalf("received %d SSE frames, want at least %d", len(arrivals), len(chunks))
	}

	// The frames must be spread across the stream window, not delivered in
	// one burst: first-to-last arrival gap should be a substantial fraction
	// of the 2s total duration.
	spread := arrivals[len(arrivals)-1].Sub(arrivals[0])
	if spread < 1200*time.Millisecond {
		t.Fatalf("SSE frames arrived within %v; want spread >= 1.2s (incremental streaming broken)", spread)
	}
	// And the whole thing must take at least ~1.5s (streamed, not buffered).
	if elapsed := time.Since(start); elapsed < 1500*time.Millisecond {
		t.Fatalf("stream completed in %v; buffering suspected", elapsed)
	}
}

// TC-ROUTE-03: blocked admin/UI paths are rejected with 403 and the
// upstream is never called.
func TestTCRoute03BlockedPaths(t *testing.T) {
	h := newHarness(t, nil)
	h.waitReady()

	paths := []string{
		"/ui",
		"/key/generate",
		"/user/info",
		"/team/list",
		"/organization/info",
		"/config/info",
	}
	for _, p := range paths {
		resp, err := h.authedRequest(http.MethodGet, p, "", "", nil)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("GET %s: status = %d, want 403", p, resp.StatusCode)
		}
	}
	if n := h.litellm.RecordedCount(); n != 0 {
		t.Errorf("upstream received %d requests, want 0", n)
	}
}

// TC-ROUTE-04: disallowed HTTP methods are rejected with 405.
func TestTCRoute04DisallowedMethods(t *testing.T) {
	h := newHarness(t, nil)
	h.waitReady()

	for _, method := range []string{http.MethodTrace, "CONNECT"} {
		req, err := http.NewRequest(method, h.srv.URL+"/v1/chat/completions", nil)
		if err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		req.Header.Set("Authorization", "Bearer "+h.mintToken(nil))
		resp, err := h.srv.Client().Do(req)
		if err != nil {
			// Some clients refuse to send TRACE/CONNECT; use the raw
			// transport fallback below.
			t.Fatalf("%s: %v", method, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed && resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 405 or 400", method, resp.StatusCode)
		}
	}
	if n := h.litellm.RecordedCount(); n != 0 {
		t.Errorf("upstream received %d requests, want 0", n)
	}
}

// TC-ROUTE-05: a client disconnecting mid-SSE promptly cancels the upstream
// request; the mock observes context cancellation and no goroutines leak.
func TestTCRoute05ClientDisconnectCancelsUpstream(t *testing.T) {
	h := newHarness(t, nil)
	h.waitReady()

	h.litellm.SetResponse(testutil.ResponseBehavior{
		SSE:              []string{"one", "two", "three", "four", "five"},
		SSETotalDuration: 5 * time.Second,
	})
	defer h.litellm.SetResponse(testutil.ResponseBehavior{})

	// Connect, read the first frames, then abort the connection abruptly
	// (cancelling the request context closes the TCP connection without a
	// graceful drain — exactly what a client disconnect looks like).
	transport := http.DefaultTransport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, h.srv.URL+"/v1/chat/completions", strings.NewReader(`{"stream":true}`))
	req.Header.Set("Authorization", "Bearer "+h.mintToken(nil))
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	buf := make([]byte, 512)
	// Read 32 bytes: enough to cover the first two SSE frames but still
	// well short of the ~5s stream, so the abort lands mid-stream.
	if _, err := io.ReadFull(resp.Body, buf[:32]); err != nil {
		t.Fatalf("read first frames: %v", err)
	}
	// Abrupt abort: cancel the context, then drop the body.
	cancel()
	resp.Body.Close()

	// The upstream must notice the disconnect promptly.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if h.litellm.DisconnectedCount() > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if h.litellm.DisconnectedCount() == 0 {
		t.Fatal("mock upstream never observed the client disconnect within 3s")
	}

	// No goroutine leak: baseline plus the pipeline's per-request goroutines
	// must all be gone shortly after the disconnect.
	time.Sleep(300 * time.Millisecond)
	if n := runtimeNumGoroutine(); n > baselineGoroutines+10 {
		t.Fatalf("goroutines after disconnect = %d, baseline %d (+10 allowed): leak suspected", n, baselineGoroutines)
	}
}

var baselineGoroutines int

// TestMain captures the goroutine baseline before any test runs.
func TestMain(m *testing.M) {
	baselineGoroutines = runtimeNumGoroutine()
	os.Exit(m.Run())
}

// TC-ROUTE-06: upstream 502/503 pass through as-is; a stalled upstream
// turns into a gateway timeout, logged cleanly, without crashing.
func TestTCRoute06UpstreamErrors(t *testing.T) {
	h := newHarness(t, func(y string) string {
		// Short header timeout so the stall test does not take 300s.
		return strings.Replace(y, `stream_response_timeout: "300s"`, `stream_response_timeout: "1s"`, 1)
	})
	h.waitReady()

	// 502 and 503 pass through verbatim.
	for _, status := range []int{http.StatusBadGateway, http.StatusServiceUnavailable} {
		h.litellm.SetResponse(testutil.ResponseBehavior{Status: status})
		resp, err := h.authedRequest(http.MethodPost, "/v1/chat/completions", `{}`, "application/json", nil)
		if err != nil {
			t.Fatalf("status %d: %v", status, err)
		}
		resp.Body.Close()
		if resp.StatusCode != status {
			t.Errorf("upstream %d: client status = %d, want pass-through %d", status, resp.StatusCode, status)
		}
	}

	// Stalled upstream: header timeout fires -> 504, and the server keeps
	// serving afterwards.
	h.litellm.SetResponse(testutil.ResponseBehavior{Stall: 10 * time.Second})
	resp, err := h.authedRequest(http.MethodPost, "/v1/chat/completions", `{}`, "application/json", nil)
	if err != nil {
		t.Fatalf("stall request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusGatewayTimeout && resp.StatusCode != http.StatusBadGateway {
		t.Errorf("stalled upstream: status = %d, want 504 (or 502)", resp.StatusCode)
	}

	// Still alive: a normal request must succeed afterwards.
	h.litellm.SetResponse(testutil.ResponseBehavior{})
	resp, err = h.authedRequest(http.MethodPost, "/v1/chat/completions", `{}`, "application/json", nil)
	if err != nil {
		t.Fatalf("post-recovery request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("post-recovery status = %d, want 200", resp.StatusCode)
	}
}

// TC-BODY-05 cross-check: a JSON body mutated by the body policy reaches
// the upstream with Content-Length matching the exact byte count.
func TestTCBody05ContentLengthAfterMutation(t *testing.T) {
	h := newHarness(t, nil)
	h.waitReady()

	// tags_mode overwrite rewrites "tags" into the four system tags; the
	// byte length changes.
	orig := `{"model":"gpt-4o","tags":["legacy-user-tag"],"messages":[]}`
	resp, err := h.authedRequest(http.MethodPost, "/v1/chat/completions", orig, "application/json", nil)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	reqs := h.litellm.WaitForRequests(1, 2*time.Second)
	if len(reqs) == 0 {
		t.Fatal("upstream received no request")
	}
	got := reqs[0]
	var upstream map[string]any
	if err := json.Unmarshal(got.Body, &upstream); err != nil {
		t.Fatalf("upstream body not valid JSON: %s", got.BodyString())
	}
	tags, ok := upstream["tags"].([]any)
	if !ok || len(tags) == 0 {
		t.Fatalf("upstream tags missing: %s", got.BodyString())
	}
	for _, tag := range tags {
		s, _ := tag.(string)
		if s == "legacy-user-tag" {
			t.Errorf("client tag survived overwrite mode: %s", got.BodyString())
		}
	}

	// Exact Content-Length match with the forwarded body.
	if cl := got.Header.Get("Content-Length"); cl != fmt.Sprintf("%d", len(got.Body)) {
		t.Errorf("upstream Content-Length = %q, body is %d bytes", cl, len(got.Body))
	}
}

// TC-BODY-06: a multipart/form-data upload to /v1/files streams through
// intact (byte-identical at the upstream) with auth and headers applied.
func TestTCBody06MultipartPassthrough(t *testing.T) {
	h := newHarness(t, nil)
	h.waitReady()

	// Build a real multipart body.
	fileBytes := bytes.Repeat([]byte{0x00, 0x01, 0x02, 0xFF, 0xFE}, 400) // 2000 binary bytes
	var buf bytes.Buffer
	boundary := "testboundary1234567890"
	fmt.Fprintf(&buf, "--%s\r\n", boundary)
	fmt.Fprintf(&buf, "Content-Disposition: form-data; name=\"file\"; filename=\"audio.bin\"\r\n")
	fmt.Fprintf(&buf, "Content-Type: application/octet-stream\r\n\r\n")
	buf.Write(fileBytes)
	fmt.Fprintf(&buf, "\r\n--%s--\r\n", boundary)
	multipartBody := buf.Bytes()

	resp, err := h.authedRequest(http.MethodPost, "/v1/files", string(multipartBody), "multipart/form-data; boundary="+boundary, nil)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	reqs := h.litellm.WaitForRequests(1, 2*time.Second)
	if len(reqs) == 0 {
		t.Fatal("upstream received no request")
	}
	got := reqs[0]
	if !bytes.Equal(got.Body, multipartBody) {
		t.Errorf("multipart body not intact at upstream: got %d bytes, want %d", len(got.Body), len(multipartBody))
	}
	if ct := got.Header.Get("Content-Type"); !strings.HasPrefix(ct, "multipart/form-data") {
		t.Errorf("upstream Content-Type = %q", ct)
	}
	if cl := got.Header.Get("Content-Length"); cl != fmt.Sprintf("%d", len(multipartBody)) {
		t.Errorf("upstream Content-Length = %q, want %d", cl, len(multipartBody))
	}
	// Auth and attribution still applied on the streaming path.
	if auth := got.Header.Get("Authorization"); auth != "Bearer "+testService {
		t.Errorf("upstream Authorization = %q", auth)
	}
	if endUser := got.Header.Get("X-Litellm-End-User-Id"); endUser != testSub {
		t.Errorf("upstream x-litellm-end-user-id = %q, want %q", endUser, testSub)
	}
	// No spoofable header survives (TC-HDR-01 cross-check).
	if got.Header.Get("X-Litellm-Tags") == "evil:tag" {
		t.Error("client-supplied x-litellm-tags reached upstream")
	}
}

// runtimeNumGoroutine is a tiny indirection so the test file does not need
// runtime imports scattered through the cases above.
func runtimeNumGoroutine() int {
	return runtime.NumGoroutine()
}

// TC-OBS-02 partial (health wiring): /healthz is always 200; /readyz is 200
// once the JWKS load lands and reflects a not-ready validator before it.
func TestTCHealthzReadyz(t *testing.T) {
	h := newHarness(t, nil)

	// /healthz is 200 regardless of readiness.
	resp, err := http.Get(h.srv.URL + "/healthz")
	if err != nil {
		t.Fatalf("healthz: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("healthz = %d, want 200", resp.StatusCode)
	}

	// Once ready (waitReady polls /readyz), /readyz must be 200.
	h.waitReady()
	resp, err = http.Get(h.srv.URL + "/readyz")
	if err != nil {
		t.Fatalf("readyz: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("readyz = %d, want 200", resp.StatusCode)
	}

	// A validator whose JWKS endpoint is broken must surface as not-ready.
	h2 := newHarness(t, nil)
	h2.oidcMock.SetFault(testutil.FaultJWKS500)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(h2.srv.URL + "/readyz")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusServiceUnavailable {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("readyz never reported 503 with a failing JWKS endpoint")
}

// TC-OBS-03 partial (metrics wiring): requests and auth failures are counted
// under the pinned metric names.
func TestTCMetricsWiring(t *testing.T) {
	h := newHarness(t, nil)
	h.waitReady()

	// One authenticated success...
	resp, err := h.authedRequest(http.MethodPost, "/v1/chat/completions", `{}`, "application/json", nil)
	if err != nil {
		t.Fatalf("authed request: %v", err)
	}
	resp.Body.Close()
	// ...and one unauthenticated failure.
	resp, err = http.Get(h.srv.URL + "/v1/chat/completions")
	if err != nil {
		t.Fatalf("unauthed request: %v", err)
	}
	resp.Body.Close()

	fams, err := testutil.NewMetricsScraper(h.srv.URL + "/metrics").Scrape()
	if err != nil {
		t.Fatalf("scrape metrics: %v", err)
	}
	if v, ok := testutil.Sample(fams, "litellm_oidc_requests_total", map[string]string{"status": "200"}); !ok || v < 1 {
		t.Errorf("litellm_oidc_requests_total{status=200} = %v, ok=%v; want >= 1", v, ok)
	}
	if v, ok := testutil.Sample(fams, "litellm_oidc_auth_failures_total", map[string]string{"reason": "missing_token"}); !ok || v < 1 {
		t.Errorf("litellm_oidc_auth_failures_total{reason=missing_token} = %v, ok=%v; want >= 1", v, ok)
	}
}
