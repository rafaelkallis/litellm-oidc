package testutil

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"
)

// RecordedRequest captures everything a test needs to assert on for a
// request that reached the mock LiteLLM upstream: method, path (with query),
// headers, and body. Disconnected reports whether the client went away
// before the mock finished writing its response (observed via
// r.Context().Done()).
type RecordedRequest struct {
	Method       string
	Path         string // includes the query string, as received
	Header       http.Header
	Body         []byte
	ReceivedAt   time.Time
	Disconnected bool
}

// BodyString returns the recorded body as a string.
func (r *RecordedRequest) BodyString() string { return string(r.Body) }

// HeaderValues returns all values for the named canonical header.
func (r *RecordedRequest) HeaderValues(name string) []string {
	return r.Header.Values(name)
}

// MockLiteLLM is an in-process stand-in for the LiteLLM Proxy. It records
// every request (headers + body) for assertions and can respond with JSON,
// SSE streams, chunked bodies, or arbitrary status codes.
type MockLiteLLM struct {
	server *httptest.Server

	mu       sync.Mutex
	recorded []RecordedRequest
	response ResponseBehavior
}

// ResponseBehavior configures what the mock responds with for the next
// requests (until replaced by SetResponse again).
type ResponseBehavior struct {
	// Status is the HTTP status code. Default 200.
	Status int
	// Headers are set on the response. Use Transfer-Encoding: chunked here
	// (with a Flusher-based body) or add arbitrary headers.
	Headers map[string]string

	// JSON is marshalled and written as the body with Content-Type
	// application/json. Ignored when SSE or Raw is set.
	JSON any

	// SSE, when non-empty, serves a text/event-stream: each element becomes
	// one "data: <line>\n\n" frame, and "[DONE]" is appended unless already
	// present. Chunks are flushed individually so the client observes a real
	// stream, and delays between chunks are interrupted promptly if the
	// client disconnects (the handler watches r.Context().Done()).
	SSE []string
	// SSEDelay is the pause between SSE frames; useful for testing timeouts
	// and incremental streaming. Default 0. Use SSETotalDuration for
	// TC-ROUTE-02-style tests that need a stream spanning 2+ seconds.
	SSEDelay time.Duration
	// SSETotalDuration spreads the SSE frames evenly across this duration
	// (frame gap = duration / (len(SSE)-1)). It overrides SSEDelay when
	// non-zero.
	SSETotalDuration time.Duration

	// Chunked writes body in many small writes with flushes in between,
	// without SSE framing. Ignored when SSE is set.
	Chunked []string

	// Raw is written verbatim as the body when neither SSE nor Chunked is
	// set and JSON is nil.
	Raw []byte

	// Stall, when non-zero, makes the handler sleep for that long before
	// writing anything (after recording the request), simulating a hung
	// upstream for TC-ROUTE-06-style timeout tests. The sleep is aborted if
	// the client disconnects. Combine with Status to control what is
	// written after the stall, or leave the handler hanging past the
	// client's timeout.
	Stall time.Duration
}

// NewMockLiteLLM starts a mock LiteLLM proxy responding with a trivial JSON
// completion until SetResponse changes the behavior. The returned server is
// already serving; use URL() as litellm.base_url.
func NewMockLiteLLM() *MockLiteLLM {
	m := &MockLiteLLM{
		response: ResponseBehavior{JSON: map[string]any{"id": "chatcmpl-mock", "object": "chat.completion"}},
	}
	m.server = httptest.NewServer(http.HandlerFunc(m.handle))
	return m
}

// URL is the mock's base URL.
func (m *MockLiteLLM) URL() string { return m.server.URL }

// Close shuts the server down.
func (m *MockLiteLLM) Close() { m.server.Close() }

// SetResponse changes what subsequent requests are answered with.
func (m *MockLiteLLM) SetResponse(b ResponseBehavior) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.response = b
}

// Recorded returns a snapshot of all requests received so far, oldest first.
func (m *MockLiteLLM) Recorded() []RecordedRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]RecordedRequest, len(m.recorded))
	copy(out, m.recorded)
	return out
}

// RecordedCount returns the number of requests received so far.
func (m *MockLiteLLM) RecordedCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.recorded)
}

// Reset forgets all recorded requests (and keeps the current response).
func (m *MockLiteLLM) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recorded = nil
}

// WaitForRequests blocks until at least n requests have been recorded or the
// timeout elapses. It returns the requests recorded so far. Useful after
// issuing a proxied request to make the assertion deterministic without
// fixed sleeps.
func (m *MockLiteLLM) WaitForRequests(n int, timeout time.Duration) []RecordedRequest {
	deadline := time.Now().Add(timeout)
	for {
		reqs := m.Recorded()
		if len(reqs) >= n {
			return reqs
		}
		if time.Now().After(deadline) {
			return reqs
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (m *MockLiteLLM) handle(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read body: "+err.Error(), http.StatusInternalServerError)
		return
	}
	rec := RecordedRequest{
		Method:     r.Method,
		Path:       r.URL.RequestURI(),
		Header:     r.Header.Clone(),
		Body:       body,
		ReceivedAt: time.Now(),
	}
	m.mu.Lock()
	m.recorded = append(m.recorded, rec)
	behavior := m.response
	m.mu.Unlock()

	if behavior.Stall > 0 {
		if !sleepInterruptible(r.Context(), behavior.Stall) {
			// Client gave up during the stall.
			m.markDisconnected(rec)
			return
		}
	}

	status := behavior.Status
	if status == 0 {
		status = http.StatusOK
	}
	for k, v := range behavior.Headers {
		w.Header().Set(k, v)
	}

	switch {
	case len(behavior.SSE) > 0:
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.WriteHeader(status)
		flusher, ok := w.(http.Flusher)
		delay := behavior.SSEDelay
		if behavior.SSETotalDuration > 0 && len(behavior.SSE) > 1 {
			delay = behavior.SSETotalDuration / time.Duration(len(behavior.SSE)-1)
		}
		for _, chunk := range behavior.SSE {
			if _, err := fmt.Fprintf(w, "data: %s\n\n", chunk); err != nil {
				m.markDisconnected(rec)
				return
			}
			if ok {
				flusher.Flush()
			}
			if delay > 0 {
				// Abort promptly on client disconnect instead of sleeping
				// through the whole inter-chunk gap.
				if !sleepInterruptible(r.Context(), delay) {
					m.markDisconnected(rec)
					return
				}
			}
		}
		if !containsDone(behavior.SSE) {
			_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
			if ok {
				flusher.Flush()
			}
		}
	case len(behavior.Chunked) > 0:
		// Many small writes + flushes make net/http fall back to chunked
		// transfer encoding when no Content-Length is set.
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(status)
		flusher, ok := w.(http.Flusher)
		for _, part := range behavior.Chunked {
			if _, err := io.WriteString(w, part); err != nil {
				return
			}
			if ok {
				flusher.Flush()
			}
		}
	default:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		switch {
		case behavior.JSON != nil:
			_ = json.NewEncoder(w).Encode(behavior.JSON)
		case behavior.Raw != nil:
			_, _ = w.Write(behavior.Raw)
		}
	}
}

func containsDone(chunks []string) bool {
	for _, c := range chunks {
		if strings.Contains(c, "[DONE]") {
			return true
		}
	}
	return false
}

// markDisconnected flags the recorded request with the given timestamp as
// having seen a client disconnect.
func (m *MockLiteLLM) markDisconnected(rec RecordedRequest) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.recorded) - 1; i >= 0; i-- {
		if m.recorded[i].ReceivedAt.Equal(rec.ReceivedAt) {
			m.recorded[i].Disconnected = true
			return
		}
	}
}

// sleepInterruptible sleeps for d, returning false if ctx is cancelled or
// the deadline expires first (in which case the sleep was cut short).
func sleepInterruptible(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// DisconnectedCount returns how many recorded requests observed a client
// disconnect.
func (m *MockLiteLLM) DisconnectedCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, r := range m.recorded {
		if r.Disconnected {
			n++
		}
	}
	return n
}

// DefaultSSEChunks returns a small, realistic OpenAI-style SSE body: two
// chat.completion.chunk deltas and the [DONE] terminator.
func DefaultSSEChunks() []string {
	chunk1 := map[string]any{
		"id":      "chatcmpl-mock",
		"object":  "chat.completion.chunk",
		"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"role": "assistant", "content": "Hel"}}},
	}
	chunk2 := map[string]any{
		"id":      "chatcmpl-mock",
		"object":  "chat.completion.chunk",
		"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"content": "lo"}}},
	}
	b1, _ := json.Marshal(chunk1)
	b2, _ := json.Marshal(chunk2)
	return []string{string(b1), string(b2), "[DONE]"}
}

// SSEBehavior is a shortcut for a streaming text/event-stream response using
// the provided chunks (DefaultSSEChunks if nil).
func SSEBehavior(chunks []string) ResponseBehavior {
	if chunks == nil {
		chunks = DefaultSSEChunks()
	}
	return ResponseBehavior{SSE: chunks}
}
