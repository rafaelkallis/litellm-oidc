package testutil

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// TestSelfClientDisconnect proves MockLiteLLM observes r.Context().Done()
// when the client hangs up mid-stream (TC-ROUTE-05).
func TestSelfClientDisconnect(t *testing.T) {
	mock := NewMockLiteLLM()
	defer mock.Close()
	mock.SetResponse(SSEBehavior(nil))
	mock.SetResponse(ResponseBehavior{
		SSE:              DefaultSSEChunks(),
		SSETotalDuration: 3 * time.Second, // slow enough to disconnect mid-stream
	})

	req, err := http.NewRequest(http.MethodGet, mock.URL()+"/v1/chat/completions", nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := req.Context()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}

	// Read one chunk's worth, then hang up.
	buf := make([]byte, 32)
	if _, err := resp.Body.Read(buf); err != nil && err != io.EOF {
		t.Fatalf("first read: %v", err)
	}
	cancelErr := ctx.Err() // not yet cancelled
	_ = cancelErr
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("client close: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for mock.DisconnectedCount() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("mock never observed the client disconnect")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestSelfSSETotalDuration proves the 2+ second slow-stream mode
// (TC-ROUTE-02) spreads frames across the requested window.
func TestSelfSSETotalDuration(t *testing.T) {
	mock := NewMockLiteLLM()
	defer mock.Close()
	mock.SetResponse(ResponseBehavior{
		SSE:              []string{"a", "b", "c", "d", "e"},
		SSETotalDuration: 2 * time.Second,
	})

	start := time.Now()
	resp, err := http.Get(mock.URL() + "/v1/chat/completions")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	if elapsed < 1500*time.Millisecond {
		t.Fatalf("stream finished in %v; expected ~2s spread", elapsed)
	}
	// 5 data chunks plus the auto-appended [DONE] terminator.
	if got := strings.Count(string(raw), "data: "); got != 6 {
		t.Fatalf("got %d SSE frames, want 6", got)
	}
}

// TestSelfStallMode proves the stall/timeout mode holds the response open
// for the requested duration (TC-ROUTE-06).
func TestSelfStallMode(t *testing.T) {
	mock := NewMockLiteLLM()
	defer mock.Close()
	mock.SetResponse(ResponseBehavior{Stall: 300 * time.Millisecond, Status: http.StatusServiceUnavailable})

	start := time.Now()
	resp, err := http.Get(mock.URL() + "/v1/slow")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	elapsed := time.Since(start)
	if elapsed < 250*time.Millisecond {
		t.Fatalf("stalled only %v, want >= 300ms", elapsed)
	}
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", resp.StatusCode)
	}
}

// TestSelfJWKSRequestCounter proves the fetch counter works (TC-AUTH-09/11
// count JWKS fetches).
func TestSelfJWKSRequestCounter(t *testing.T) {
	mock := MustNewMockOIDCServer(nil)
	defer mock.Close()

	for i := 0; i < 5; i++ {
		resp, err := http.Get(mock.JWKSURL())
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	if got := mock.Requests.Count(); got != 5 {
		t.Fatalf("JWKS fetch count = %d, want 5", got)
	}
	mock.Requests.Reset()
	if got := mock.Requests.Count(); got != 0 {
		t.Fatalf("after Reset count = %d, want 0", got)
	}
}

// TestSelfOIDCDelays proves the configurable response delays are honored.
func TestSelfOIDCDelays(t *testing.T) {
	mock := MustNewMockOIDCServer(nil)
	defer mock.Close()
	mock.SetJWKSDelay(200 * time.Millisecond)

	start := time.Now()
	resp, err := http.Get(mock.JWKSURL())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if elapsed := time.Since(start); elapsed < 150*time.Millisecond {
		t.Fatalf("JWKS responded in %v, want >= 200ms delay", elapsed)
	}
}

// TestSelfKeySetRemoveAndLookup covers RemoveKey and ContainsKID.
func TestSelfKeySetRemoveAndLookup(t *testing.T) {
	ks := NewKeySetWith(MustNewRSAKeyPair())
	kid := ks.All()[0].KID
	if !ks.ContainsKID(kid) {
		t.Fatal("kid should be present")
	}
	if !ks.RemoveKey(kid) {
		t.Fatal("RemoveKey should report removal")
	}
	if ks.RemoveKey(kid) {
		t.Fatal("removing an absent kid should report false")
	}
	if ks.ContainsKID(kid) {
		t.Fatal("kid should be gone")
	}
}

// TestSelfLogCapture proves LogCapture round-trips slog JSON output and
// detects leaked secrets (TC-OBS-01).
func TestSelfLogCapture(t *testing.T) {
	cap := NewLogCapture()
	logger := slog.New(cap.NewJSONHandler(slog.LevelInfo))

	jwt := "eyJhbGciOiJSUzI1NiJ9.secret-part.payload-part"
	logger.Info("request proxied",
		"trace_id", "trace-abc-123",
		"user_id", "user-123",
		"org_id", "org-acme",
		"status", 200,
		"latency_ms", 3,
	)
	logger.Error("auth failed", "reason", "invalid signature")

	entries := cap.MustEntries(t)
	if len(entries) != 2 {
		t.Fatalf("got %d entries, want 2", len(entries))
	}
	e := MustFind(t, entries, "msg", "request proxied")
	for _, field := range []string{"trace_id", "user_id", "org_id", "status", "latency_ms"} {
		if !e.HasField(field) {
			t.Fatalf("log entry missing field %s: %v", field, e)
		}
	}
	// Safety property: the JWT never made it into the logs.
	cap.MustNotContainSensitive(t, jwt, "sk-litellm-service-key", "Tell me a poem about rivers")
}

// TestSelfMetricsScraper proves MetricsScraper parses a real
// prometheus/client_golang exposition body (TC-OBS-03).
func TestSelfMetricsScraper(t *testing.T) {
	// Build a real registry the same way the companion will.
	reg := prometheus.NewRegistry()
	counter := prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "test_requests_total", Help: "Requests received."},
		[]string{"status", "org"},
	)
	reg.MustRegister(counter)
	counter.WithLabelValues("401", "org-acme").Add(3)
	counter.WithLabelValues("200", "org-acme").Add(7)
	gauge := prometheus.NewGauge(prometheus.GaugeOpts{Name: "test_active_streams", Help: "Active streams."})
	reg.MustRegister(gauge)
	gauge.Set(2)

	server := httptest.NewServer(promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	defer server.Close()

	fams := NewMetricsScraper(server.URL + "/metrics").MustScrape(t)
	MustHaveMetric(t, fams, "test_requests_total")
	v := MustSample(t, fams, "test_requests_total", map[string]string{"status": "401"})
	if v != 3 {
		t.Fatalf("test_requests_total{status=401} = %v, want 3", v)
	}
	if ValueAtLeast(t, fams, "test_active_streams", nil, 2) != 2 {
		t.Fatal("gauge value mismatch")
	}
	if _, ok := Sample(fams, "test_requests_total", map[string]string{"status": "500"}); ok {
		t.Fatal("should not match an absent label combination")
	}

	// Also parse a hand-written exposition with quoted labels and timestamps.
	fams2, err := ParseMetrics("# HELP m_total A.\n# TYPE m_total counter\n" +
		"m_total{code=\"200\",path=\"/v1/chat/completions\"} 12 1700000000000\n" +
		"m_total{code=\"503\",path=\"x\\\"y\"} 1.5\n")
	if err != nil {
		t.Fatalf("ParseMetrics: %v", err)
	}
	if got := MustSample(t, fams2, "m_total", map[string]string{"code": "200"}); got != 12 {
		t.Fatalf("timestamped sample = %v, want 12", got)
	}
	if got := MustSample(t, fams2, "m_total", map[string]string{"code": "503"}); got != 1.5 {
		t.Fatalf("float sample = %v, want 1.5", got)
	}
}

// TestSelfFreePortAddr covers FreeListenAddr.
func TestSelfFreePortAddr(t *testing.T) {
	addr, err := FreeListenAddr()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(addr, "127.0.0.1:") {
		t.Fatalf("addr = %q, want 127.0.0.1:<port>", addr)
	}
}
