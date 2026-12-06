// Command mocklitellm is a standalone LiteLLM Proxy stand-in for the e2e
// compose environment (plain net/http, stdlib only — the in-process httptest
// twin lives in internal/testutil). It records every forwarded request
// (method, path+query, headers, body) into an in-memory ring and serves
// instant JSON / fast SSE on the chat-completions paths so the companion's
// overhead can be measured against a near-zero upstream.
//
// Endpoints:
//
//	POST /v1/chat/completions        instant JSON completion (recorded)
//	POST /v1/chat/completions?sse=1  fast SSE stream (recorded)
//	GET  /v1/models                  instant JSON model list (recorded)
//	GET  /_inspect?n=10              last n recorded requests as JSON
//	POST /_reset                     clear the recording ring
//	GET  /_health                    liveness
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const ringSize = 256

type recorded struct {
	Method     string      `json:"method"`
	Path       string      `json:"path"`
	Header     http.Header `json:"headers"`
	Body       string      `json:"body"`
	ReceivedAt time.Time   `json:"received_at"`
}

type recorder struct {
	mu       sync.Mutex
	ring     []recorded
	next     int
	size     int
	exported int // requests exported since the last /_reset, for /_inspect offsets
}

func (r *recorder) add(rec recorded) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.size < ringSize {
		r.ring = append(r.ring, rec)
		r.size++
		r.exported++
		return
	}
	r.ring[r.next] = rec
	r.next = (r.next + 1) % ringSize
	r.exported++
}

// last returns the last n recorded requests, oldest first.
func (r *recorder) last(n int) []recorded {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n <= 0 || n > r.size {
		n = r.size
	}
	out := make([]recorded, 0, n)
	start := (r.next - n + len(r.ring)) % len(r.ring)
	for i := 0; i < n; i++ {
		out = append(out, r.ring[(start+i)%len(r.ring)])
	}
	return out
}

func (r *recorder) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ring = nil
	r.next = 0
	r.size = 0
	r.exported = 0
}

func main() {
	addr := envOr("MOCKLITELLM_ADDR", ":9092")

	// Distroless has no shell, so the compose healthcheck runs this binary
	// with -probe as the check itself. It performs an in-process loopback
	// request against /_health on addr and exits 0/1 accordingly — no
	// second listener is started.
	for _, a := range os.Args[1:] {
		if a == "-probe" {
			os.Exit(probeHealth(addr))
		}
	}

	rec := &recorder{}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/chat/completions", chatCompletions(rec))
	mux.HandleFunc("/v1/models", models(rec))
	mux.HandleFunc("/_inspect", inspect(rec))
	mux.HandleFunc("/_reset", reset(rec))
	mux.HandleFunc("/_health", health)

	log.Printf("mocklitellm listening on %s", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatalf("mocklitellm: %v", err)
	}
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

// probeHealth GETs http://127.0.0.1:<addr-port>/_health and exits 0 when it
// answers 200. Used by the compose healthcheck (CMD /mocklitellm -probe).
func probeHealth(addr string) int {
	host := strings.TrimPrefix(addr, ":")
	// TrimPrefix only strips a leading colon; a full "host:port" addr keeps
	// its port as-is.
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host = host[i+1:]
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + host + "/_health")
	if err != nil {
		fmt.Fprintf(os.Stderr, "mocklitellm probe: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "mocklitellm probe: status %d\n", resp.StatusCode)
		return 1
	}
	return 0
}

func health(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func reset(rec *recorder) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		rec.reset()
		w.WriteHeader(http.StatusNoContent)
	}
}

func inspect(rec *recorder) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		n := 10
		if v := r.URL.Query().Get("n"); v != "" {
			parsed, err := strconv.Atoi(v)
			if err != nil || parsed < 0 {
				http.Error(w, "invalid n", http.StatusBadRequest)
				return
			}
			n = parsed
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"requests": rec.last(n)})
	}
}

func models(rec *recorder) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rec.add(recordFrom(r, nil))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"object": "list",
			"data":   []any{map[string]any{"id": "gpt-4o", "object": "model"}},
		})
	}
}

// chatCompletions answers instantly with JSON, or streams a short fast SSE
// sequence when the query string carries sse=1. Every request is recorded.
func chatCompletions(rec *recorder) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, 0, 1024)
		buf := make([]byte, 4096)
		for {
			n, err := r.Body.Read(buf)
			body = append(body, buf[:n]...)
			if err != nil {
				break
			}
		}
		rec.add(recordFrom(r, body))

		if r.URL.Query().Get("sse") == "1" {
			serveSSE(w, r)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-mock","object":"chat.completion","model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","content":"e2e ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`))
	}
}

// serveSSE writes five frames with tiny delays, flushing each one so the
// client observes incremental delivery (TC-ROUTE-02 shape, but fast: the
// whole stream takes ~5ms so it stays usable in the load test too).
func serveSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	for i := 0; i < 5; i++ {
		select {
		case <-r.Context().Done():
			return
		default:
		}
		fmt.Fprintf(w, "data: {\"id\":\"chatcmpl-mock\",\"choices\":[{\"delta\":{\"content\":\"chunk %d\"}}]}\n\n", i)
		flusher.Flush()
		time.Sleep(time.Millisecond)
	}
	_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	flusher.Flush()
}

func recordFrom(r *http.Request, body []byte) recorded {
	return recorded{
		Method:     r.Method,
		Path:       r.URL.RequestURI(),
		Header:     r.Header.Clone(),
		Body:       string(body),
		ReceivedAt: time.Now(),
	}
}
