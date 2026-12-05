// Package server implements the companion's request pipeline and HTTP
// wiring (specification section 2, FR-1, FR-2, FR-5, FR-6): bearer-token
// authentication, tenant-hierarchy mapping, header sanitization/injection,
// request-body policy, route filtering, health endpoints, and hand-off to
// the streaming proxy.
//
// Pipeline order per request:
//
//  1. Health paths (/healthz, /readyz) and /metrics bypass auth entirely.
//  2. Method allow-list: only GET/POST/PUT/PATCH/DELETE; others -> 405
//     (TC-ROUTE-04). Checked before auth so a bogus method never consumes
//     JWKS work.
//  3. Extract Bearer token -> oidc.Validator.ParseAndValidate. Any error is
//     a 401 with WWW-Authenticate: Bearer (TC-AUTH-02..08); the sentinel
//     reason is counted via obs.AuthFailure.
//  4. headers.StripPhase removes all client-supplied x-litellm-* headers
//     (TC-HDR-01) — before mapping, so a spoofed x-project-id or
//     x-client-name can never influence resolution.
//  5. mapping.Resolve on the verified claims plus the (stripped) original
//     headers. ErrUserIDMissing -> 401, ErrProjectMissing -> 400,
//     ErrProjectForbidden -> 403 (TC-MAP-*).
//  6. Route filtering (blocked path prefixes) AFTER authentication but
//     BEFORE proxying: unauthenticated requests are never distinguished
//     from authenticated ones on blocked paths (403 either way), and the
//     upstream is never contacted for them (TC-ROUTE-03).
//  7. Body policy: for applicable JSON bodies the body is buffered, guarded
//     (ErrBodyTooLarge -> 413) and possibly rewritten; for everything else
//     the body streams through untouched (TC-BODY-06).
//  8. Trace ID resolution, header injection into a CLONE of the stripped
//     headers, then proxy.Forward.
//
// Every pipeline request is wrapped by logPipeline (accesslog.go), which
// emits one obs.AccessEntry per request — including rejections — with
// latency measured from pipeline entry to handler return (for SSE that is
// end of stream). Health and metrics endpoints are deliberately not
// access-logged.
package server

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/rafaelkallis/litellm-oidc/internal/bodypolicy"
	"github.com/rafaelkallis/litellm-oidc/internal/headers"
	"github.com/rafaelkallis/litellm-oidc/internal/mapping"
	"github.com/rafaelkallis/litellm-oidc/internal/obs"
	"github.com/rafaelkallis/litellm-oidc/internal/oidc"
)

// AllowedMethods are the HTTP methods the companion proxies (FR-5).
var AllowedMethods = map[string]bool{
	http.MethodGet:    true,
	http.MethodPost:   true,
	http.MethodPut:    true,
	http.MethodPatch:  true,
	http.MethodDelete: true,
}

// Options configures the Server.
type Options struct {
	// BlockedPathPrefixes lists path prefixes rejected with 403 before any
	// proxying (TC-ROUTE-03).
	BlockedPathPrefixes []string
	// HealthzPath / ReadyzPath / MetricsPath are the observability paths
	// served with auth bypassed. Empty disables the endpoint.
	HealthzPath string
	ReadyzPath  string
	MetricsPath string
	// Logger receives pipeline events; nil falls back to slog.Default().
	Logger *slog.Logger
}

// Server is the fully wired companion HTTP handler. Build it with New.
type Server struct {
	// cfg is the current RuntimeConfig snapshot. It is read by every
	// request handler and replaced by SetConfig from the reload goroutine,
	// so it is an atomic.Pointer: concurrent reload + traffic must be
	// race-free, and each request must observe a consistent snapshot.
	cfg     atomic.Pointer[RuntimeConfig]
	opts    Options
	logger  *slog.Logger
	proxy   Proxy
	metrics Metrics
	mux     *http.ServeMux
}

// Proxy is the upstream-forwarding surface the server needs. *proxy.Proxy
// satisfies it.
type Proxy interface {
	Forward(w http.ResponseWriter, r *http.Request)
}

// Metrics is the observability surface used by the pipeline. *obs.Obs
// satisfies it; nil disables metrics.
type Metrics interface {
	AuthFailure(reason string)
}

// RuntimeConfig carries everything the pipeline needs from the current
// configuration snapshot. It is replaced wholesale on SIGHUP reload (see
// SetConfig), so the pipeline always sees a consistent set of options; a
// reload never disturbs a request that already started (it holds its own
// cfg pointer).
type RuntimeConfig struct {
	// Validator authenticates bearer tokens (FR-1). Required.
	Validator *oidc.Validator
	// Headers sanitizes ingress and injects upstream headers (FR-3).
	// Required.
	Headers *headers.Processor
	// BodyPolicy guards and rewrites applicable JSON bodies (FR-4); nil
	// disables body handling entirely.
	BodyPolicy *bodypolicy.Policy
	// MappingOptions drives tenant-hierarchy resolution (FR-2).
	MappingOptions mapping.Options
	// TagFormat lists the system tag templates (body "overwrite" mode and
	// x-litellm-tags come from the headers processor).
	TagFormat []string
	// TraceIDHeaderName is the header receiving the resolved trace id
	// upstream (the response side is handled by headers.ResponsePhase).
	TraceIDHeaderName string
}

// New builds the server. cfg must be non-nil; p the streaming proxy.
// metrics may be nil (disables auth-failure counters).
func New(cfg *RuntimeConfig, p Proxy, metrics Metrics, opts Options) *Server {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	s := &Server{opts: opts, logger: opts.Logger, proxy: p, metrics: metrics}
	s.cfg.Store(cfg)
	mux := http.NewServeMux()
	if opts.MetricsPath != "" {
		if h, ok := metrics.(interface{ Handler() http.Handler }); ok {
			mux.Handle(opts.MetricsPath, h.Handler())
		}
	}
	mux.Handle("/", s.logPipeline(s.servePipeline))
	s.mux = mux
	return s
}

// SetConfig swaps in a reloaded configuration snapshot atomically. Requests
// already in flight keep the snapshot they started with.
func (s *Server) SetConfig(cfg *RuntimeConfig) {
	s.cfg.Store(cfg)
}

// Handler returns the root HTTP handler (observability middleware wraps it).
func (s *Server) Handler() http.Handler { return s }

// ServeHTTP routes health/metrics to their handlers and everything else
// through the pipeline.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if isHealthPath(r.URL.Path, s.opts.HealthzPath, s.opts.ReadyzPath) {
		s.serveHealth(w, r)
		return
	}
	s.mux.ServeHTTP(w, r)
}

// servePipeline runs steps 2-8 of the package-comment pipeline for one
// request. It always uses the config snapshot current at entry. The
// access-log wrapper (logPipeline) supplies st — nil only for health and
// metrics paths, which skip the pipeline steps below entirely.
func (s *Server) servePipeline(w http.ResponseWriter, r *http.Request, st *pipelineState) {
	cfg := s.cfg.Load()

	// Method allow-list before anything expensive (TC-ROUTE-04).
	if !AllowedMethods[r.Method] {
		st.reject(w, "method_not_allowed")
		w.Header().Set("Allow", "GET, POST, PUT, PATCH, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// 1. Authenticate (FR-1, TC-AUTH-*).
	token, err := bearerToken(r)
	if err != nil {
		s.authFailure(w, st, obs.ReasonMissingToken, err)
		return
	}
	claims, err := cfg.Validator.ParseAndValidate(token)
	if err != nil {
		s.authFailure(w, st, authFailureReason(err), err)
		return
	}

	// 2. Strip untrusted headers BEFORE mapping, so client-supplied
	// x-litellm-* / spoofable identity headers cannot influence resolution
	// (FR-3, TC-HDR-01).
	headersProc := cfg.Headers
	headersProc.StripPhase(r)

	// 3. Resolve the tenant hierarchy from verified claims + stripped
	// headers (FR-2, TC-MAP-*).
	res, err := mapping.Resolve(claims.Raw, r.Header, cfg.MappingOptions)
	if err != nil {
		s.mappingError(w, st, err)
		return
	}

	// Identity is now fully resolved; record it for the access log.
	st.recordIdentity(res)

	// 4. Route filtering after auth, before proxying (TC-ROUTE-03).
	if isBlockedPath(r.URL.Path, s.opts.BlockedPathPrefixes) {
		st.reject(w, "blocked_path")
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	// 5. Body policy (FR-4, TC-BODY-*). Only applicable JSON bodies are
	// buffered and possibly rewritten; everything else streams through.
	contentLength := r.ContentLength
	if pol := cfg.BodyPolicy; pol != nil && pol.Applicable(r.URL.Path, r.Header.Get("Content-Type")) {
		body, err := pol.ReadBody(r.Body, contentLength)
		if err != nil {
			if errors.Is(err, bodypolicy.ErrBodyTooLarge) {
				st.reject(w, "body_too_large")
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			st.reject(w, "body_read_failed")
			http.Error(w, "failed to read request body", http.StatusBadRequest)
			return
		}
		result, err := pol.Apply(body, systemTags(cfg, res))
		if err != nil {
			switch {
			case errors.Is(err, bodypolicy.ErrInvalidJSON):
				// Conservative default: forward the original bytes
				// unmodified rather than reject a functioning client.
			case errors.Is(err, bodypolicy.ErrBodyTooLarge):
				st.reject(w, "body_too_large")
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			default:
				st.reject(w, "body_process_failed")
				http.Error(w, "failed to process request body", http.StatusInternalServerError)
				return
			}
		} else if result.Transformed {
			body = result.Body
			contentLength = int64(result.Length)
		}
		if contentLength < 0 {
			// The inbound request was chunked; the body is now fully
			// buffered, so the exact length is known.
			contentLength = int64(len(body))
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = contentLength
		r.Header.Set("Content-Length", strconv.FormatInt(contentLength, 10))
	}

	// 6. Trace ID resolution (FR-3, TC-HDR-06): resolve from the ORIGINAL
	// (stripped) headers so client-supplied trace ids are honored, echo it
	// on the response, and inject it upstream.
	traceID := headersProc.ResolveTraceID(r.Header)
	st.setTraceID(traceID)
	headersProc.ResponsePhase(w.Header(), traceID)

	// 7. Inject trusted headers into a CLONE of the stripped request
	// headers, so the inbound request (and any logging of it) is untouched.
	upstreamHeader := r.Header.Clone()
	identity := headers.Identity{
		UserID:    res.UserID,
		Email:     res.Email,
		AuthSub:   res.AuthSub,
		OrgID:     res.OrgID,
		TeamID:    res.TeamID,
		ProjectID: res.ProjectID,
		ClientID:  res.ClientID,
	}
	headersProc.InjectPhase(upstreamHeader, identity)
	upstreamHeader.Set(cfg.TraceIDHeaderName, traceID)
	r.Header = upstreamHeader

	// 8. Forward to the streaming proxy (FR-5).
	s.proxy.Forward(w, r)
}

// mappingError maps a mapping.Resolve error to its HTTP status.
func (s *Server) mappingError(w http.ResponseWriter, st *pipelineState, err error) {
	switch {
	case errors.Is(err, mapping.ErrUserIDMissing):
		s.authFailure(w, st, obs.ReasonOther, err)
	case errors.Is(err, mapping.ErrProjectMissing):
		st.reject(w, "project_id_missing")
		http.Error(w, "project id missing", http.StatusBadRequest)
	case errors.Is(err, mapping.ErrProjectForbidden):
		st.reject(w, "project_forbidden")
		http.Error(w, "project not allowed for org", http.StatusForbidden)
	default:
		st.reject(w, "mapping_failed")
		http.Error(w, "identity resolution failed", http.StatusInternalServerError)
	}
}

// systemTags renders the configured tag format templates with the resolved
// identity, producing the system tag list for body-policy "overwrite" mode.
func systemTags(cfg *RuntimeConfig, res mapping.Result) []string {
	replacer := strings.NewReplacer(
		"{org_id}", res.OrgID,
		"{team_id}", res.TeamID,
		"{project_id}", res.ProjectID,
		"{client_id}", res.ClientID,
	)
	tags := make([]string, 0, len(cfg.TagFormat))
	for _, tmpl := range cfg.TagFormat {
		tags = append(tags, replacer.Replace(tmpl))
	}
	return tags
}

// bearerToken extracts the Bearer token from the Authorization header.
func bearerToken(r *http.Request) (string, error) {
	const prefix = "Bearer "
	h := r.Header.Get("Authorization")
	if h == "" {
		return "", errNoAuthHeader
	}
	if len(h) < len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return "", errBadScheme
	}
	token := strings.TrimSpace(h[len(prefix):])
	if token == "" {
		return "", errEmptyToken
	}
	return token, nil
}

// authFailure writes the FR-1 401 response and records the failure reason.
func (s *Server) authFailure(w http.ResponseWriter, st *pipelineState, reason string, err error) {
	if s.metrics != nil {
		s.metrics.AuthFailure(reason)
	}
	st.reject(w, "auth_failed")
	s.logger.Debug("authentication failed", "reason", reason, "error", err.Error())
	w.Header().Set("WWW-Authenticate", `Bearer realm="litellm-oidc"`)
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

// authFailureReason maps an oidc sentinel error to an obs reason label.
func authFailureReason(err error) string {
	switch {
	case errors.Is(err, oidc.ErrMissingToken):
		return obs.ReasonMissingToken
	case errors.Is(err, oidc.ErrMalformed):
		return obs.ReasonMalformed
	case errors.Is(err, oidc.ErrInvalidSignature):
		return obs.ReasonInvalidSignature
	case errors.Is(err, oidc.ErrExpired):
		return obs.ReasonExpired
	case errors.Is(err, oidc.ErrNotYetValid):
		return obs.ReasonNotYetValid
	case errors.Is(err, oidc.ErrIssuerMismatch):
		return obs.ReasonIssuerMismatch
	case errors.Is(err, oidc.ErrAudienceMismatch):
		return obs.ReasonAudienceMismatch
	default:
		return obs.ReasonOther
	}
}

// isBlockedPath reports whether the path starts with any configured blocked
// prefix.
func isBlockedPath(path string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if prefix != "" && strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// isHealthPath reports whether path is one of the health endpoints (metrics
// is routed separately, through the mux).
func isHealthPath(path, healthz, readyz string) bool {
	return (healthz != "" && path == healthz) || (readyz != "" && path == readyz)
}
