package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestTransportTuning pins the upstream connection-pool knobs (TC-NFR-01).
// The companion proxies a single upstream at high request rates; with
// DefaultTransport's MaxIdleConnsPerHost=2 every request beyond two
// concurrent ones paid a fresh TCP connect + teardown (measured: 718
// TIME_WAIT sockets in one 8-worker e2e run). These assertions guard
// against a regression to the defaults — and against accidentally weakening
// the inherited timeouts while tuning the pool.
func TestTransportTuning(t *testing.T) {
	p, err := New(Options{BaseURL: "http://upstream.test:9092"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	tr, ok := p.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport is %T, want *http.Transport", p.client.Transport)
	}
	if tr.MaxIdleConns != maxIdleConns {
		t.Errorf("MaxIdleConns = %d, want %d", tr.MaxIdleConns, maxIdleConns)
	}
	if tr.MaxIdleConnsPerHost != maxIdleConnsPerHost {
		t.Errorf("MaxIdleConnsPerHost = %d, want %d (DefaultTransport's 2 caused the TIME_WAIT storm)",
			tr.MaxIdleConnsPerHost, maxIdleConnsPerHost)
	}
	if tr.IdleConnTimeout != idleConnTimeout {
		t.Errorf("IdleConnTimeout = %v, want %v", tr.IdleConnTimeout, idleConnTimeout)
	}
	// Timeouts inherited from DefaultTransport must survive the tuning.
	if tr.ResponseHeaderTimeout != DefaultStreamResponseTimeout {
		t.Errorf("ResponseHeaderTimeout = %v, want %v", tr.ResponseHeaderTimeout, DefaultStreamResponseTimeout)
	}
	if tr.TLSHandshakeTimeout != 10*time.Second {
		t.Errorf("TLSHandshakeTimeout = %v, want DefaultTransport's 10s (not weakened)", tr.TLSHandshakeTimeout)
	}
	if tr.ExpectContinueTimeout != 1*time.Second {
		t.Errorf("ExpectContinueTimeout = %v, want DefaultTransport's 1s (not weakened)", tr.ExpectContinueTimeout)
	}
}

// TestForwardReusesUpstreamConnections is the behavioral regression test for
// connection pooling: 20 sequential requests to the same upstream must open
// exactly ONE TCP connection. With the pre-fix transport (and any code path
// that fails to drain bodies to EOF, which is what returns a connection to
// the idle pool) each request opens its own connection.
func TestForwardReusesUpstreamConnections(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"chatcmpl-mock","choices":[]}`)
	}))
	defer srv.Close()

	p, err := New(Options{BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	var connects int32
	for i := 0; i < 20; i++ {
		ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
			ConnectDone: func(_, _ string, _ error) { atomic.AddInt32(&connects, 1) },
		})
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
			strings.NewReader(`{"model":"gpt-4o","messages":[]}`)).WithContext(ctx)
		rec := httptest.NewRecorder()
		p.Forward(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d: status %d, want 200 (body: %s)", i, rec.Code, rec.Body.String())
		}
		// The body must have been fully forwarded (drained to EOF), or the
		// connection would not return to the pool for the next request.
		if got := rec.Body.String(); !strings.Contains(got, "chatcmpl-mock") {
			t.Fatalf("request %d: response body not fully copied: %q", i, got)
		}
	}
	if got := atomic.LoadInt32(&connects); got != 1 {
		t.Errorf("got %d TCP connects for 20 sequential requests, want 1 (connections not being pooled/reused)", got)
	}
}

// TestForwardPoolsUnderConcurrentBursts checks the pool survives a
// concurrency spike: a burst of 60 in-flight requests is followed by a
// second identical burst. The second burst must be served almost entirely
// from the idle pool (few new connects), which is only possible when
// MaxIdleConnsPerHost is large enough to retain the burst's connections.
// With DefaultTransport's PerHost=2 the second burst would re-connect for
// ~all 60 requests.
func TestForwardPoolsUnderConcurrentBursts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[]}`)
	}))
	defer srv.Close()

	p, err := New(Options{BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	burst := func() {
		var wg sync.WaitGroup
		for i := 0; i < 60; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
					strings.NewReader(`{"messages":[]}`))
				rec := httptest.NewRecorder()
				p.Forward(rec, req)
				if rec.Code != http.StatusOK {
					t.Errorf("burst request: status %d, want 200", rec.Code)
				}
			}()
		}
		wg.Wait()
		// Give the transport a moment to hand the closed-response conns back
		// to the idle pool before counting.
		time.Sleep(100 * time.Millisecond)
	}

	var connects int32
	ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		ConnectDone: func(_, _ string, _ error) { atomic.AddInt32(&connects, 1) },
	})

	traceRequests := func() {
		var wg sync.WaitGroup
		for i := 0; i < 60; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
					strings.NewReader(`{"messages":[]}`)).WithContext(ctx)
				rec := httptest.NewRecorder()
				p.Forward(rec, req)
				if rec.Code != http.StatusOK {
					t.Errorf("traced request: status %d, want 200", rec.Code)
				}
			}()
		}
		wg.Wait()
		time.Sleep(100 * time.Millisecond)
	}

	burst()         // warm the pool (untraced; its connects don't count)
	traceRequests() // second wave: should ride the pooled connections
	if got := atomic.LoadInt32(&connects); got > 10 {
		t.Errorf("got %d new TCP connects for a 60-request wave after a warm burst, want <=10 (pool not retaining connections)", got)
	}
}
