package obs

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/rafaelkallis/litellm-oidc/internal/testutil"
)

// metricsScraper targets a test server's /metrics.
func metricsScraper(url string) *testutil.MetricsScraper {
	return testutil.NewMetricsScraper(url + "/metrics")
}

// okHandler returns a handler answering 200 after the given delay.
func okHandler(delay time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(delay)
		w.WriteHeader(http.StatusOK)
	})
}

// sampleValue returns the value of the first sample matching wantLabels.
func sampleValue(t *testing.T, fams []testutil.MetricFamily, name string, wantLabels map[string]string) float64 {
	t.Helper()
	v, ok := testutil.Sample(fams, name, wantLabels)
	if !ok {
		t.Fatalf("metric %s with labels %v not found", name, wantLabels)
	}
	return v
}

// histogramSamples collects the samples of a histogram family whose given
// label matches want (e.g. status="200").
func histogramSamples(fams []testutil.MetricFamily, name, label, want string) []testutil.MetricSample {
	var out []testutil.MetricSample
	for _, f := range fams {
		if f.Name != name {
			continue
		}
		for _, s := range f.Samples {
			if s.Labels[label] == want {
				out = append(out, s)
			}
		}
	}
	return out
}

// TestMiddlewareCountsRequestsAndLatency is TC-OBS-03's core: several
// requests with different methods and statuses, then a scrape asserting the
// labeled counter and the latency histogram.
func TestMiddlewareCountsRequestsAndLatency(t *testing.T) {
	reg := prometheus.NewRegistry()
	o := New(reg, nil)
	server := httptest.NewServer(o.Handler())
	t.Cleanup(server.Close)

	mux := http.NewServeMux()
	mux.Handle("POST /v1/chat/completions", okHandler(time.Millisecond))
	mux.Handle("GET /v1/models", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	mux.Handle("GET /v1/error", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	h := o.Middleware(mux)

	do := func(method, path string) {
		req := httptest.NewRequest(method, path, nil)
		resp := httptest.NewRecorder()
		h.ServeHTTP(resp, req)
	}

	do("POST", "/v1/chat/completions")
	do("POST", "/v1/chat/completions")
	do("GET", "/v1/models")
	do("GET", "/v1/error")

	fams := metricsScraper(server.URL).MustScrape(t)

	want := []struct {
		method, template, status string
		n                        float64
	}{
		{"POST", "POST /v1/chat/completions", "200", 2},
		{"GET", "GET /v1/models", "404", 1},
		{"GET", "GET /v1/error", "500", 1},
	}
	for _, w := range want {
		v := sampleValue(t, fams, MetricRequestsTotal, map[string]string{
			LabelMethod:       w.method,
			LabelPathTemplate: w.template,
			LabelStatus:       w.status,
		})
		if v != w.n {
			t.Fatalf("%s{method=%s,path_template=%s,status=%s} = %v, want %v",
				MetricRequestsTotal, w.method, w.template, w.status, v, w.n)
		}
	}
	// The path_template label must stay a bounded route pattern (or the
	// placeholder), never the concrete request path: every
	// /v1/messages/<id> would otherwise mint a new time series.
	for _, f := range fams {
		if f.Name != MetricRequestsTotal {
			continue
		}
		for _, s := range f.Samples {
			pt := s.Labels[LabelPathTemplate]
			if pt == pathTemplatePlaceholder {
				continue
			}
			if strings.HasSuffix(pt, "/completions/") || strings.Count(pt, "/") > 3 {
				t.Fatalf("path_template %q looks like a concrete path, not a route template", pt)
			}
		}
	}

	samples := histogramSamples(fams, MetricUpstreamLatency+"_bucket", LabelStatus, "200")
	if len(samples) == 0 {
		t.Fatalf("no %s_bucket samples for status 200", MetricUpstreamLatency)
	}
	seenCount, seenSum := false, false
	for _, s := range histogramSamples(fams, MetricUpstreamLatency+"_count", LabelStatus, "200") {
		if s.Value != 2 {
			t.Fatalf("histogram count = %v, want 2", s.Value)
		}
		seenCount = true
	}
	for _, s := range histogramSamples(fams, MetricUpstreamLatency+"_sum", LabelStatus, "200") {
		if s.Value > 0 {
			seenSum = true
		}
	}
	if !seenCount || !seenSum {
		t.Fatalf("histogram samples incomplete (count=%v sum=%v)", seenCount, seenSum)
	}
}

// TestMiddlewareNoTemplateFallsBackToUnknown covers pipelines not served
// through a ServeMux: the path_template label must be the placeholder.
func TestMiddlewareNoTemplateFallsBackToUnknown(t *testing.T) {
	reg := prometheus.NewRegistry()
	o := New(reg, nil)
	server := httptest.NewServer(o.Handler())
	t.Cleanup(server.Close)

	h := o.Middleware(okHandler(0))
	resp := httptest.NewRecorder()
	h.ServeHTTP(resp, httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil))

	v := sampleValue(t, metricsScraper(server.URL).MustScrape(t), MetricRequestsTotal, map[string]string{
		LabelMethod:       "POST",
		LabelPathTemplate: pathTemplatePlaceholder,
		LabelStatus:       "200",
	})
	if v != 1 {
		t.Fatalf("requests_total = %v, want 1", v)
	}
}

// TestMiddlewareActiveStreamsLifecycle: an SSE response increments
// active_streams while it is open; when the request context is cancelled —
// exactly what a client disconnect produces — the handler returns and the
// gauge is decremented back to zero.
func TestMiddlewareActiveStreamsLifecycle(t *testing.T) {
	reg := prometheus.NewRegistry()
	o := New(reg, nil)
	server := httptest.NewServer(o.Handler())
	t.Cleanup(server.Close)
	scraper := metricsScraper(server.URL)

	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	handlerDone := make(chan struct{})
	sse := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("data: hello\n\n"))
		w.(http.Flusher).Flush()
		close(started)
		<-r.Context().Done()
		close(handlerDone)
	})

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		o.Middleware(sse).ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(ctx, "POST", "/v1/chat/completions", nil))
	}()

	// Wait until the stream is actually open before asserting the gauge.
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("handler never started streaming")
	}

	// While the stream is open the gauge is 1.
	if v := sampleValue(t, scraper.MustScrape(t), MetricActiveStreams, nil); v != 1 {
		t.Fatalf("active_streams = %v, want 1 while stream open", v)
	}

	cancel()
	select {
	case <-handlerDone:
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not return after context cancellation")
	}
	wg.Wait()

	// The counter still records the stream as a completed 200 request.
	fams := scraper.MustScrape(t)
	if v := sampleValue(t, fams, MetricActiveStreams, nil); v != 0 {
		t.Fatalf("active_streams = %v after disconnect, want 0", v)
	}
	if v := sampleValue(t, fams, MetricRequestsTotal, map[string]string{
		LabelMethod: "POST", LabelStatus: "200",
	}); v != 1 {
		t.Fatalf("requests_total = %v, want 1 for the streamed request", v)
	}
}

// waitForActiveStreams polls the metrics endpoint until active_streams reads
// want, failing the test if timeout elapses first. The middleware decrements
// the gauge on the server's handler goroutine only after ServeHTTP returns,
// which is after a handler's own "returning" signal: a scrape issued on that
// signal can legitimately still observe the stream as active. Polling bounds
// that test-side race without weakening the assertion — a gauge that never
// reaches want (a real stream leak) still fails at the deadline.
func waitForActiveStreams(t *testing.T, scraper *testutil.MetricsScraper, want float64) {
	t.Helper()
	const timeout = 2 * time.Second
	const interval = 10 * time.Millisecond
	deadline := time.Now().Add(timeout)
	for {
		fams, err := scraper.Scrape()
		if err != nil {
			t.Fatalf("scrape active_streams: %v", err)
		}
		v := sampleValue(t, fams, MetricActiveStreams, nil)
		if v == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("active_streams = %v after %s, want %v", v, timeout, want)
		}
		time.Sleep(interval)
	}
}

// TestMiddlewareClientDisconnect proves the active_streams gauge is
// decremented when a real client hangs up mid-stream over a real socket:
// the server sees the connection close, cancels the request context, the
// handler returns, and the gauge lands back at zero.
func TestMiddlewareClientDisconnect(t *testing.T) {
	reg := prometheus.NewRegistry()
	o := New(reg, nil)

	// Metrics are scraped from their own server: the SSE server below is
	// blocked in the streaming handler, and httptest serves connections
	// one at a time, so scraping the same server would deadlock.
	metricsSrv := httptest.NewServer(o.Handler())
	t.Cleanup(metricsSrv.Close)

	handlerReturned := make(chan struct{})
	upstream := httptest.NewServer(o.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("data: first\n\n"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(handlerReturned)
	})))
	t.Cleanup(upstream.Close)

	resp, err := http.Get(upstream.URL + "/v1/chat/completions")
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 32)
	if _, err := resp.Body.Read(buf); err != nil {
		t.Fatalf("read first chunk: %v", err)
	}
	resp.Body.Close() // client disconnect

	select {
	case <-handlerReturned:
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not return after client disconnect")
	}

	// Scrape the metrics endpoint while the server is still up, waiting for
	// the middleware's decrement (which follows the handler's return).
	waitForActiveStreams(t, testutil.NewMetricsScraper(metricsSrv.URL+"/metrics"), 0)
}

// TestMiddlewareNonSSENotCountedAsStream checks the gauge only moves for
// text/event-stream responses.
func TestMiddlewareNonSSENotCountedAsStream(t *testing.T) {
	reg := prometheus.NewRegistry()
	o := New(reg, nil)
	server := httptest.NewServer(o.Handler())
	t.Cleanup(server.Close)

	o.Middleware(okHandler(0)).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/v1/models", nil))

	fams := metricsScraper(server.URL).MustScrape(t)
	if v := sampleValue(t, fams, MetricActiveStreams, nil); v != 0 {
		t.Fatalf("active_streams = %v, want 0 for a non-SSE response", v)
	}
}

// TestAuthFailureIncrementsCounter covers the auth-failure helper across
// the documented reasons (TC-OBS-03 auth-failure part).
func TestAuthFailureIncrementsCounter(t *testing.T) {
	reg := prometheus.NewRegistry()
	o := New(reg, nil)
	server := httptest.NewServer(o.Handler())
	t.Cleanup(server.Close)

	reasons := []string{
		ReasonMissingToken, ReasonMalformed, ReasonInvalidSignature,
		ReasonExpired, ReasonNotYetValid, ReasonIssuerMismatch,
		ReasonAudienceMismatch, ReasonOther,
	}
	for _, reason := range reasons {
		o.AuthFailure(reason)
	}
	o.AuthFailure(ReasonMissingToken) // second missing_token

	fams := metricsScraper(server.URL).MustScrape(t)
	for _, reason := range reasons {
		want := 1.0
		if reason == ReasonMissingToken {
			want = 2
		}
		if v := sampleValue(t, fams, MetricAuthFailures, map[string]string{LabelReason: reason}); v != want {
			t.Fatalf("%s{reason=%s} = %v, want %v", MetricAuthFailures, reason, v, want)
		}
	}
}
