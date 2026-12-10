package obs

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/rafaelkallis/litellm-oidc/internal/testutil"
)

// newTestObs builds an Obs on a fresh registry (the production wiring).
func newTestObs(t *testing.T) *Obs {
	t.Helper()
	return New(prometheus.NewRegistry(), nil)
}

// TestHandlerServesRegistryMetrics checks that Handler exposes everything
// registered on the registry passed to New (TC-OBS-03 mechanics).
func TestHandlerServesRegistryMetrics(t *testing.T) {
	o := newTestObs(t)
	o.SetReady(true)
	o.AuthFailure(ReasonMissingToken)

	// One request through the middleware so the labeled families
	// (requests_total, upstream_latency) have at least one series —
	// uninitialized Vec families are legitimately absent from the
	// exposition.
	resp := httptest.NewRecorder()
	o.Middleware(okHandler(0)).ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/v1/models", nil))
	if resp.Code != http.StatusOK {
		t.Fatalf("middleware status = %d, want 200", resp.Code)
	}

	server := httptest.NewServer(o.Handler())
	t.Cleanup(server.Close)

	fams := metricsScraper(server.URL).MustScrape(t)
	for _, name := range []string{
		MetricRequestsTotal, MetricAuthFailures, MetricUpstreamLatency,
		MetricActiveStreams, MetricReady,
	} {
		if !testutil.HasMetric(fams, name) {
			t.Fatalf("metric %s missing from scrape", name)
		}
	}
	if v := sampleValue(t, fams, MetricReady, nil); v != 1 {
		t.Fatalf("%s = %v, want 1 after SetReady(true)", MetricReady, v)
	}
	if v := sampleValue(t, fams, MetricAuthFailures, map[string]string{LabelReason: ReasonMissingToken}); v != 1 {
		t.Fatalf("%s{reason=missing_token} = %v, want 1", MetricAuthFailures, v)
	}
}

// TestSetReadyToggles checks the ready gauge flips both ways.
func TestSetReadyToggles(t *testing.T) {
	o := newTestObs(t)
	server := httptest.NewServer(o.Handler())
	t.Cleanup(server.Close)
	scraper := metricsScraper(server.URL)

	o.SetReady(true)
	if v := sampleValue(t, scraper.MustScrape(t), MetricReady, nil); v != 1 {
		t.Fatalf("ready = %v, want 1", v)
	}
	o.SetReady(false)
	if v := sampleValue(t, scraper.MustScrape(t), MetricReady, nil); v != 0 {
		t.Fatalf("ready = %v, want 0", v)
	}
	o.SetReady(true)
	if v := sampleValue(t, scraper.MustScrape(t), MetricReady, nil); v != 1 {
		t.Fatalf("ready = %v, want 1 after re-toggle", v)
	}
}

// TestNewIsReadyZeroByDefault: a companion that has not finished loading
// config/JWKS must not advertise readiness (readiness probe semantics).
func TestNewIsReadyZeroByDefault(t *testing.T) {
	o := newTestObs(t)
	server := httptest.NewServer(o.Handler())
	t.Cleanup(server.Close)
	if v := sampleValue(t, metricsScraper(server.URL).MustScrape(t), MetricReady, nil); v != 0 {
		t.Fatalf("ready = %v, want 0 before SetReady(true)", v)
	}
}

// TestConcurrentRequestsAreCounted is a race-detector exercise: many
// goroutines hammer the middleware and the counter ends up exact.
func TestConcurrentRequestsAreCounted(t *testing.T) {
	o := newTestObs(t)
	server := httptest.NewServer(o.Handler())
	t.Cleanup(server.Close)

	const n = 50
	var wg sync.WaitGroup
	h := o.Middleware(okHandler(0))
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp := httptest.NewRecorder()
			h.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/v1/models", nil))
			if resp.Code != http.StatusOK {
				t.Errorf("status = %d, want 200", resp.Code)
			}
		}()
	}
	wg.Wait()

	v := sampleValue(t, metricsScraper(server.URL).MustScrape(t),
		MetricRequestsTotal, map[string]string{LabelMethod: "GET", LabelStatus: "200"})
	if v != n {
		t.Fatalf("requests_total = %v, want %d", v, n)
	}
}

// TestAccessLogDoesNotLeakTokenInIdentityFields documents the intent behind
// the closed AccessEntry struct: even if a caller mistakenly stuffs a
// token-shaped string into an identity field, the emitted JSON line carries
// it under its declared key and the logger never adds Authorization-style
// material of its own — the belt-and-braces check is that the token appears
// exactly once, under user_id, and nowhere else (TC-OBS-01's safety test).
func TestAccessLogDoesNotLeakTokenInIdentityFields(t *testing.T) {
	capture := testutil.NewLogCapture()
	logger := slog.New(capture.NewJSONHandler(slog.LevelDebug))
	accessLog := NewAccessLogger(logger)

	jwt := "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhY2NpZGVudCJ9.f4k3S1GN4Tur3"
	accessLog.Log(AccessEntry{
		TraceID:        "trace-1",
		UserID:         jwt, // operator error: token in an identity field
		Method:         "POST",
		Path:           "/v1/messages",
		UpstreamStatus: 200,
		Latency:        12 * time.Millisecond,
	})

	entries := capture.MustEntries(t)
	if len(entries) != 1 {
		t.Fatalf("got %d log entries, want 1", len(entries))
	}
	if got := entries[0]["user_id"]; got != jwt {
		t.Fatalf("user_id = %v, want the (mistakenly) passed value", got)
	}
	// The only occurrence of the token is the user_id value itself: no
	// header/token/api_key/prompt material was added by the logger.
	raw := capture.String()
	if strings.Count(raw, jwt) != 1 {
		t.Fatalf("token appears %d times in output, want exactly 1 (its field value)", strings.Count(raw, jwt))
	}
	for _, key := range []string{"authorization", "api_key", "apikey", "bearer", "prompt", "completion"} {
		if strings.Contains(strings.ToLower(raw), key) {
			t.Fatalf("log output contains sensitive key %q", key)
		}
	}
}
