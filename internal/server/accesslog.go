package server

import (
	"net/http"
	"time"

	"github.com/rafaelkallis/litellm-oidc/internal/mapping"
	"github.com/rafaelkallis/litellm-oidc/internal/obs"
)

// statusWriter is the server pipeline's own status-capturing
// ResponseWriter. The obs middleware's trackingResponseWriter records
// status/latency only for its own metrics (its fields are unexported), so
// the access log cannot read from it; this wrapper exists to give the
// pipeline a capture of its own.
//
// Same happens-before contract as obs's tracking writer: all writes happen
// on the single handler goroutine, and the fields are read only after
// ServeHTTP has returned, so no extra synchronization is needed.
type statusWriter struct {
	http.ResponseWriter
	wrote  bool
	status int
}

func (w *statusWriter) Header() http.Header { return w.ResponseWriter.Header() }

func (w *statusWriter) WriteHeader(code int) {
	if !w.wrote {
		w.wrote = true
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

// Flush forwards to the underlying flusher so SSE implementations that
// flush per event keep working through the access-log wrapper.
func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// pipelineState carries per-request access-log context through the
// pipeline. It is filled in progressively (reason on the first rejection,
// trace id and identity once they resolve) and turned into an AccessEntry
// by the logging wrapper after the pipeline returns.
type pipelineState struct {
	start   time.Time
	traceID string
	// reason is empty on success and a short constant label on any
	// rejection (e.g. "auth_failed", "blocked_path"). It never contains
	// token, key, or body content.
	reason string
	// identity fields, resolved mid-pipeline; empty on pre-resolution
	// rejections.
	userID    string
	orgID     string
	teamID    string
	projectID string
	clientID  string
}

// logPipeline is the access-log wrapper around the pipeline: it measures
// latency from entry to pipeline return (for SSE responses that is the
// handler's return, i.e. end of stream, since the streaming proxy only
// returns after the upstream stream is fully relayed), captures the status
// actually sent to the client, and emits exactly one AccessEntry.
//
// Health endpoints (/healthz, /readyz) and /metrics are NOT logged: they
// are infrastructure probes scraped every few seconds by orchestrators and
// Prometheus, so they would drown the audit trail in noise (a documented
// decision — see servePipeline). Everything else is logged, including
// rejections (401/403/405/413/400): the reason field distinguishes them.
func (s *Server) logPipeline(next func(w http.ResponseWriter, r *http.Request, st *pipelineState)) http.Handler {
	access := obs.NewAccessLogger(s.logger)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isHealthPath(r.URL.Path, s.opts.HealthzPath, s.opts.ReadyzPath) || isMetricsPath(r.URL.Path, s.opts.MetricsPath) {
			// Infrastructure endpoints: deliberately not access-logged.
			next(w, r, nil)
			return
		}
		st := &pipelineState{start: time.Now()}
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next(sw, r, st)
		entry := obs.AccessEntry{
			TraceID:        st.traceID,
			UserID:         st.userID,
			OrgID:          st.orgID,
			TeamID:         st.teamID,
			ProjectID:      st.projectID,
			ClientID:       st.clientID,
			Method:         r.Method,
			Path:           r.URL.Path,
			UpstreamStatus: sw.status,
			Latency:        time.Since(st.start),
			Error:          st.reason,
		}
		access.Log(entry)
	})
}

// isMetricsPath reports whether path is the metrics endpoint (routed via
// the mux when configured).
func isMetricsPath(path, metricsPath string) bool {
	return metricsPath != "" && path == metricsPath
}

// setTraceID records the resolved trace id for the access entry. The id is
// a header-safe token (see headers.ResolveTraceID), never a credential.
func (st *pipelineState) setTraceID(traceID string) {
	if st != nil {
		st.traceID = traceID
	}
}

// recordIdentity copies the resolved tenant hierarchy into the access-log
// state. Only the closed scalar identity fields are copied — never claims,
// headers, or tokens.
func (st *pipelineState) recordIdentity(res mapping.Result) {
	if st == nil {
		return
	}
	st.userID = res.UserID
	st.orgID = res.OrgID
	st.teamID = res.TeamID
	st.projectID = res.ProjectID
	st.clientID = res.ClientID
}

// reject marks the request as rejected with a short constant reason label.
// Reason strings are a fixed vocabulary (auth_failed, blocked_path,
// method_not_allowed, body_too_large, ...); they never embed the
// authorization header, error text carrying token material, or body
// content.
func (st *pipelineState) reject(w http.ResponseWriter, reason string) {
	if st != nil && st.reason == "" {
		st.reason = reason
	}
}
