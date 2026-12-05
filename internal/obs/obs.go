// Package obs implements the observability surface of the litellm-oidc
// companion (spec FR-6, section 4 NFRs): Prometheus metrics for the proxy
// pipeline, a readiness gauge, and a structured access logger that never
// sees Authorization headers, tokens, API keys, or request bodies.
//
// The server flight registers the metrics handler returned by Obs.Handler
// under /metrics; obs itself owns no routing or health endpoints.
package obs

import (
	"log/slog"
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metric names exposed by the companion. Prefixed with the project name so
// the companion's own series are unambiguous next to any litellm proxy
// metrics scraped into the same collector.
const (
	MetricRequestsTotal   = "litellm_oidc_requests_total"
	MetricAuthFailures    = "litellm_oidc_auth_failures_total"
	MetricUpstreamLatency = "litellm_oidc_upstream_latency_seconds"
	MetricActiveStreams   = "litellm_oidc_active_streams"
	MetricReady           = "litellm_oidc_ready"

	LabelMethod       = "method"
	LabelStatus       = "status"
	LabelPathTemplate = "path_template"
	LabelReason       = "reason"
)

// Auth failure reasons accepted by AuthFailure.
const (
	ReasonMissingToken     = "missing_token"
	ReasonMalformed        = "malformed"
	ReasonInvalidSignature = "invalid_signature"
	ReasonExpired          = "expired"
	ReasonNotYetValid      = "not_yet_valid"
	ReasonIssuerMismatch   = "issuer_mismatch"
	ReasonAudienceMismatch = "audience_mismatch"
	ReasonOther            = "other"
)

// pathTemplatePlaceholder is used when no ServeMux route template is
// available (the pipeline is not served through a *http.ServeMux).
const pathTemplatePlaceholder = "unknown"

// Obs owns the companion's Prometheus collectors. All methods are safe for
// concurrent use.
type Obs struct {
	requests    *prometheus.CounterVec
	authFails   *prometheus.CounterVec
	upstreamLat *prometheus.HistogramVec
	streams     prometheus.Gauge
	ready       prometheus.Gauge

	handler http.Handler
}

// New registers the companion metrics on reg and returns the Obs facade.
// Pass a fresh prometheus.NewRegistry() in tests and production (never the
// global default registry: the process/go-runtime collectors are not wanted
// in the companion's minimal footprint). logger is accepted for interface
// stability with the server flight; the metrics path itself does not log.
func New(reg *prometheus.Registry, logger *slog.Logger) *Obs {
	_ = logger
	o := &Obs{
		requests: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: MetricRequestsTotal,
				Help: "Requests proxied (or rejected) by the companion, by method, route template, and status.",
			},
			[]string{LabelMethod, LabelPathTemplate, LabelStatus},
		),
		authFails: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: MetricAuthFailures,
				Help: "Authentication failures by reason.",
			},
			[]string{LabelReason},
		),
		upstreamLat: prometheus.NewHistogramVec(
			prometheus.HistogramOpts{
				Name:    MetricUpstreamLatency,
				Help:    "End-to-end request latency through the pipeline (proxy overhead plus upstream LLM time), by status.",
				Buckets: []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 300, 600},
			},
			[]string{LabelStatus},
		),
		streams: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: MetricActiveStreams,
				Help: "Currently open SSE (text/event-stream) responses.",
			},
		),
		ready: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: MetricReady,
				Help: "1 when config and JWKS are loaded and valid, 0 otherwise.",
			},
		),
	}
	reg.MustRegister(o.requests, o.authFails, o.upstreamLat, o.streams, o.ready)
	o.ready.Set(0)
	o.handler = promhttp.HandlerFor(reg, promhttp.HandlerOpts{})
	return o
}

// Handler serves the /metrics exposition from the registry passed to New.
// Route registration is the server flight's concern.
func (o *Obs) Handler() http.Handler { return o.handler }

// AuthFailure increments litellm_oidc_auth_failures_total{reason=reason}.
// Use the Reason* constants: missing_token, malformed, invalid_signature,
// expired, not_yet_valid, issuer_mismatch, audience_mismatch, other.
func (o *Obs) AuthFailure(reason string) {
	o.authFails.WithLabelValues(reason).Inc()
}

// SetReady flips the litellm_oidc_ready gauge (1 = ready, 0 = not ready).
func (o *Obs) SetReady(ready bool) {
	v := 0.0
	if ready {
		v = 1
	}
	o.ready.Set(v)
}
