package obs

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// sseContentType is the response Content-Type that marks a response as an
// event stream for the active_streams gauge.
const sseContentType = "text/event-stream"

// Middleware wraps the whole request pipeline. It counts every request in
// litellm_oidc_requests_total{method,path_template,status}, observes the
// end-to-end latency in litellm_oidc_upstream_latency_seconds{status}, and
// tracks litellm_oidc_active_streams for SSE responses (Content-Type
// text/event-stream), decrementing the gauge when ServeHTTP returns.
//
// Middleware must be the outermost wrapper of the pipeline, and the
// pipeline must be served through a *http.ServeMux for the path_template
// label to carry the route pattern (ServeMux stamps r.Pattern on the same
// request it passes down); otherwise the label falls back to "unknown". The
// concrete request path is deliberately never used as a label: it would
// make the label set unbounded (every /v1/messages/<id> a new series).
//
// Streaming handlers must honor request-context cancellation (the section 4
// NFR requires exactly that): a client disconnecting mid-stream cancels the
// context, the handler returns, and the gauge is decremented here — the
// single goroutine that owns the response is the only one that touches it.
func (o *Obs) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		tw := &trackingResponseWriter{ResponseWriter: w, onStream: o.streams.Inc}

		next.ServeHTTP(tw, r)

		status := strconv.Itoa(tw.status)
		o.requests.WithLabelValues(r.Method, pathTemplate(r), status).Inc()
		o.upstreamLat.WithLabelValues(status).Observe(time.Since(start).Seconds())
		if tw.streaming {
			o.streams.Dec()
		}
	})
}

// pathTemplate returns the ServeMux route pattern stamped on the request
// (e.g. "GET /v1/chat/completions"), or the placeholder.
func pathTemplate(r *http.Request) string {
	if r.Pattern != "" {
		return r.Pattern
	}
	return pathTemplatePlaceholder
}

// trackingResponseWriter records the status code and whether the response
// turned out to be an SSE stream, incrementing the active_streams gauge
// (via onStream) the moment the response is identified as streaming — so
// the gauge counts the stream for its whole lifetime, not just after it
// ends. All writes happen on the single handler goroutine; the middleware
// reads the fields only after ServeHTTP has returned (a happens-before edge
// via goroutine termination), so no extra synchronization is needed.
type trackingResponseWriter struct {
	http.ResponseWriter
	onStream  func()
	wrote     bool
	status    int
	streaming bool
}

func (w *trackingResponseWriter) Header() http.Header { return w.ResponseWriter.Header() }

func (w *trackingResponseWriter) WriteHeader(code int) {
	if !w.wrote {
		w.wrote = true
		w.status = code
		if isSSE(w.Header()) {
			w.streaming = true
			w.onStream()
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *trackingResponseWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

// Flush forwards to the underlying flusher so SSE implementations that
// flush per event keep working through the middleware.
func (w *trackingResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// isSSE reports whether the current response headers mark an event stream.
func isSSE(h http.Header) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(h.Get("Content-Type"))), sseContentType)
}
