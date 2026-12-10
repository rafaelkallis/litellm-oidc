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
// concurrency spike: after a warm burst has filled the idle pool with one
// connection per in-flight request, a second identical burst must be served
// entirely from those pooled connections (no new TCP connects), which is
// only possible when MaxIdleConnsPerHost is large enough to retain the
// burst's connections. With DefaultTransport's PerHost=2 the second burst
// would re-connect for ~all 60 requests.
//
// The warm-up is synchronized on purpose. The mock upstream holds every warm
// request until all burstSize of them have arrived, so exactly burstSize
// connections are open simultaneously and are all handed back to the idle
// pool. Merely launching a burst does NOT guarantee that: how many of its
// requests are actually in flight at the same time depends on the scheduler,
// so under load the warm burst could peak at far fewer than burstSize
// connections (observed 18-60 with -race), leaving a smaller idle pool and
// forcing the measured burst to dial the shortfall (observed 14-31 connects).
// That scheduling dependence was the flake; the barrier removes it.
//
// No post-burst sleep is needed: the transport returns a connection to its
// idle pool (tryPutIdleConn) before the response body's Read reports EOF, so
// by the time Forward returns every connection is already pooled.
func TestForwardPoolsUnderConcurrentBursts(t *testing.T) {
	const (
		burstSize      = 60
		maxNewConnects = 10
	)

	var warmPhase atomic.Bool
	var arrived atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Warm-up barrier: block until all burstSize warm requests are in
		// flight, guaranteeing that many concurrent connections. The timeout
		// only guards against a hung dial; it is never reached in practice.
		if warmPhase.Load() {
			if arrived.Add(1) == burstSize {
				close(release)
			}
			select {
			case <-release:
			case <-time.After(30 * time.Second):
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[]}`)
	}))
	defer srv.Close()

	p, err := New(Options{BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	burst := func(ctx context.Context) {
		var wg sync.WaitGroup
		for i := 0; i < burstSize; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
					strings.NewReader(`{"messages":[]}`)).WithContext(ctx)
				rec := httptest.NewRecorder()
				p.Forward(rec, req)
				if rec.Code != http.StatusOK {
					t.Errorf("burst request: status %d, want 200", rec.Code)
				}
			}()
		}
		wg.Wait()
	}

	// Warm the pool (untraced; its connects don't count). The barrier above
	// makes this deterministic: burstSize simultaneous connections are
	// established and then returned to the idle pool.
	warmPhase.Store(true)
	burst(context.Background())
	warmPhase.Store(false)

	// Second wave: every request should ride a pooled connection, so no new
	// TCP connects are expected. The bound tolerates a little transport
	// housekeeping while still going red if pooling regressed (PerHost=2
	// would dial for ~58 of the 60 requests).
	var connects int32
	ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		ConnectDone: func(_, _ string, _ error) { atomic.AddInt32(&connects, 1) },
	})
	burst(ctx)
	if got := atomic.LoadInt32(&connects); got > maxNewConnects {
		t.Errorf("got %d new TCP connects for a %d-request wave after a warm burst, want <=%d (pool not retaining connections)",
			got, burstSize, maxNewConnects)
	}
}
