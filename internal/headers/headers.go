// Package headers implements ingress header sanitization and upstream
// header injection for the LiteLLM companion proxy (specification FR-3).
//
// The package is pure header manipulation: it never opens sockets or
// serves HTTP. Callers hand it a *http.Request (StripPhase) or an
// http.Header (InjectPhase, trace helpers) and receive sanitized /
// enriched header sets to forward to the upstream LiteLLM proxy.
//
// Security properties:
//   - All incoming headers matching any configured strip prefix
//     (default "x-litellm-") are removed before injection, case-
//     insensitively, so a client cannot spoof LiteLLM attribution
//     headers (TC-HDR-01).
//   - The client's Authorization header is unconditionally overwritten
//     with the service API key; the key is never logged and never
//     appears in error values (TC-HDR-02).
//   - The x-litellm-spend-logs-metadata payload is size-guarded to stay
//     well under the 2 KB header limit.
package headers

import (
	"log/slog"
	"net/http"
	"strings"
)

// Default header names and prefixes, mirroring the `headers:` block of
// config.example.yaml.
const (
	DefaultStripPrefixes         = "x-litellm-"
	DefaultEndUserIDHeader       = "x-litellm-end-user-id"
	DefaultMetadataHeader        = "x-litellm-spend-logs-metadata"
	DefaultTagsHeader            = "x-litellm-tags"
	DefaultTraceIDHeader         = "x-litellm-trace-id"
	DefaultEnableRedactionHeader = "x-litellm-enable-message-redaction"
	DefaultTimeoutHeader         = "x-litellm-timeout"
	DefaultNumRetriesHeader      = "x-litellm-num-retries"
	defaultMetadataMaxBytes      = 1900 // header target: < 2 KB
	defaultMaxTraceIDLen         = 128
	defaultTagFormatOrg          = "org:{org_id}"
	defaultTagFormatTeam         = "team:{team_id}"
	defaultTagFormatProject      = "project:{project_id}"
	defaultTagFormatClient       = "client:{client_id}"
)

// Identity is the verified per-request identity resolved from the OIDC
// token and tenant mapping. It is deliberately self-contained: Wave-2
// integration adapts internal/mapping results into this struct.
//
// Empty fields are permitted; they are injected as empty-string values
// per the spec's metadata example.
type Identity struct {
	UserID    string
	Email     string
	AuthSub   string
	OrgID     string
	TeamID    string
	ProjectID string
	ClientID  string
}

// Governance carries optional governance/reliability header values.
// A nil pointer (or empty string) means "not configured": the
// corresponding header is not injected (TC-HDR-07, absent case).
type Governance struct {
	// EnableMessageRedaction, when non-nil, injects the redaction
	// governance header with the boolean's string value.
	EnableMessageRedaction *bool
	// Timeout, when non-empty, injects the timeout governance header.
	Timeout string
	// NumRetries, when non-nil, injects the retries governance header.
	NumRetries *int
}

// Options configures header names, strip prefixes and tag templates.
// Empty fields are replaced by the defaults in DefaultOptions.
type Options struct {
	// StripPrefixes lists case-insensitive header prefixes removed from
	// every ingress request before anything is injected.
	StripPrefixes []string
	// EndUserIDHeader receives the verified user id.
	EndUserIDHeader string
	// MetadataHeader receives the compact spend-logs metadata JSON.
	MetadataHeader string
	// TagsHeader receives the comma-joined tag list.
	TagsHeader string
	// TraceIDHeader receives the resolved trace id (upstream and
	// response).
	TraceIDHeader string
	// TagFormat lists tag templates with {org_id}, {team_id},
	// {project_id} and {client_id} placeholders, joined with commas in
	// the given order.
	TagFormat []string

	// Governance header values (see Governance).
	Governance Governance

	// Governance header names, defaulted below.
	EnableMessageRedactionHeader string
	TimeoutHeader                string
	NumRetriesHeader             string
}

// DefaultOptions returns Options matching config.example.yaml.
func DefaultOptions() Options {
	return Options{
		StripPrefixes:                []string{DefaultStripPrefixes},
		EndUserIDHeader:              DefaultEndUserIDHeader,
		MetadataHeader:               DefaultMetadataHeader,
		TagsHeader:                   DefaultTagsHeader,
		TraceIDHeader:                DefaultTraceIDHeader,
		TagFormat:                    []string{defaultTagFormatOrg, defaultTagFormatTeam, defaultTagFormatProject, defaultTagFormatClient},
		EnableMessageRedactionHeader: DefaultEnableRedactionHeader,
		TimeoutHeader:                DefaultTimeoutHeader,
		NumRetriesHeader:             DefaultNumRetriesHeader,
	}
}

// Processor sanitizes ingress headers and injects trusted upstream
// headers. It is stateless per request and safe for concurrent use.
type Processor struct {
	opts Options
	// serviceAPIKey is the LiteLLM service key injected as
	// "Authorization: Bearer <key>". It must never be logged or embedded
	// in returned error values.
	serviceAPIKey string
	logger        *slog.Logger
	// prefixes holds StripPrefixes lowercased for case-insensitive
	// matching.
	prefixes []string
}

// New builds a Processor. serviceAPIKey is required and used only for
// the upstream Authorization header; it is never logged. A nil logger
// disables logging (no secret ever reaches it either way).
func New(opts Options, serviceAPIKey string, logger *slog.Logger) *Processor {
	if opts.StripPrefixes == nil {
		opts.StripPrefixes = []string{DefaultStripPrefixes}
	}
	if opts.EndUserIDHeader == "" {
		opts.EndUserIDHeader = DefaultEndUserIDHeader
	}
	if opts.MetadataHeader == "" {
		opts.MetadataHeader = DefaultMetadataHeader
	}
	if opts.TagsHeader == "" {
		opts.TagsHeader = DefaultTagsHeader
	}
	if opts.TraceIDHeader == "" {
		opts.TraceIDHeader = DefaultTraceIDHeader
	}
	if len(opts.TagFormat) == 0 {
		opts.TagFormat = []string{defaultTagFormatOrg, defaultTagFormatTeam, defaultTagFormatProject, defaultTagFormatClient}
	}
	if opts.EnableMessageRedactionHeader == "" {
		opts.EnableMessageRedactionHeader = DefaultEnableRedactionHeader
	}
	if opts.TimeoutHeader == "" {
		opts.TimeoutHeader = DefaultTimeoutHeader
	}
	if opts.NumRetriesHeader == "" {
		opts.NumRetriesHeader = DefaultNumRetriesHeader
	}
	prefixes := make([]string, 0, len(opts.StripPrefixes))
	for _, p := range opts.StripPrefixes {
		prefixes = append(prefixes, strings.ToLower(p))
	}
	return &Processor{
		opts:          opts,
		serviceAPIKey: serviceAPIKey,
		logger:        logger,
		prefixes:      prefixes,
	}
}

// StripPhase removes every incoming header whose name matches any
// configured strip prefix, case-insensitively (HTTP/1 and HTTP/2
// canonicalization both collapse to the lowercased comparison here).
// Matching is done against the raw header map keys so that non-canonical
// spellings such as "x-litellm-tags" (lowercase map key) and
// "X-LiteLLM-Tags" are both caught.
//
// The request's Header map is modified in place.
func (p *Processor) StripPhase(r *http.Request) {
	removed := 0
	for key := range r.Header {
		lower := strings.ToLower(key)
		for _, prefix := range p.prefixes {
			if strings.HasPrefix(lower, prefix) {
				// delete() rather than Header.Del: Del canonicalizes the
				// key first, which would miss non-canonical map entries.
				delete(r.Header, key)
				removed++
				break
			}
		}
	}
	if removed > 0 && p.logger != nil {
		p.logger.Debug("headers: stripped untrusted ingress headers", "count", removed)
	}
}
