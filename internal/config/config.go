// Package config defines the configuration schema for litellm-oidc-companion,
// loads it from YAML with environment-variable overrides, applies defaults,
// validates it, and supports reload on SIGHUP.
//
// The schema mirrors section 5 of specification.md exactly. Every value may be
// overridden by an environment variable named
// LITELLM_OIDC_<SECTION>_<FIELD> (uppercase, section and field names joined by
// underscores), e.g. LITELLM_OIDC_LITELLM_BASE_URL. Empty env vars are treated
// as unset.
package config

import (
	"fmt"
	"time"
)

// Duration wraps time.Duration so it can be parsed from YAML strings such as
// "15m" or "300s".
type Duration struct {
	time.Duration
}

// UnmarshalYAML parses a duration string (or a bare number of nanoseconds).
func (d *Duration) UnmarshalYAML(unmarshal func(interface{}) error) error {
	var v interface{}
	if err := unmarshal(&v); err != nil {
		return err
	}
	switch t := v.(type) {
	case string:
		parsed, err := time.ParseDuration(t)
		if err != nil {
			return fmt.Errorf("invalid duration %q: %w", t, err)
		}
		d.Duration = parsed
	case int:
		d.Duration = time.Duration(t)
	case float64:
		d.Duration = time.Duration(t)
	default:
		return fmt.Errorf("invalid duration value: %v", v)
	}
	return nil
}

// MarshalYAML renders the duration in its canonical string form.
func (d Duration) MarshalYAML() (interface{}, error) {
	return d.Duration.String(), nil
}

// Server holds listener and connection-level settings.
type Server struct {
	ListenAddr            string   `yaml:"listen_addr"`
	ReadHeaderTimeout     Duration `yaml:"read_header_timeout"`
	StreamResponseTimeout Duration `yaml:"stream_response_timeout"`
	MaxHeaderBytes        int      `yaml:"max_header_bytes"`
}

// OIDC holds Pocket ID / OpenID Connect discovery and JWKS settings.
type OIDC struct {
	IssuerURL              string   `yaml:"issuer_url"`
	JWKSURL                string   `yaml:"jwks_url"`
	Audiences              []string `yaml:"audiences"`
	JWKSRefreshInterval    Duration `yaml:"jwks_refresh_interval"`
	JWKSMinRefreshCooldown Duration `yaml:"jwks_min_refresh_cooldown"`
}

// LiteLLM holds upstream proxy settings. ServiceAPIKey is resolved from the
// environment variable named by ServiceAPIKeyEnv (or the inline value); it is
// never rendered by String and must never be logged.
type LiteLLM struct {
	BaseURL             string   `yaml:"base_url"`
	ServiceAPIKeyEnv    string   `yaml:"service_api_key_env"`
	ServiceAPIKey       string   `yaml:"-"` // populated from env or inline value
	InlineServiceAPIKey string   `yaml:"service_api_key"`
	BlockedPathPrefixes []string `yaml:"blocked_path_prefixes"`
}

// Mapping holds JWT claim extraction and tenant hierarchy resolution settings.
type Mapping struct {
	UserIDClaim          string              `yaml:"user_id_claim"`
	EmailClaim           string              `yaml:"email_claim"`
	ClientIDClaims       []string            `yaml:"client_id_claims"`
	DefaultClientID      string              `yaml:"default_client_id"`
	OrgIDClaim           string              `yaml:"org_id_claim"`
	DefaultOrgID         string              `yaml:"default_org_id"`
	TeamIDClaim          string              `yaml:"team_id_claim"`
	DefaultTeamID        string              `yaml:"default_team_id"`
	ProjectHeader        string              `yaml:"project_header"`
	DefaultProjectID     string              `yaml:"default_project_id"`
	MissingProjectPolicy string              `yaml:"missing_project_policy"` // "default" | "reject"
	AllowedProjectsByOrg map[string][]string `yaml:"allowed_projects_by_org"`
}

// Headers holds ingress header stripping and upstream header injection names.
type Headers struct {
	StripPrefixes   []string `yaml:"strip_prefixes"`
	EndUserIDHeader string   `yaml:"end_user_id_header"`
	MetadataHeader  string   `yaml:"metadata_header"`
	TagsHeader      string   `yaml:"tags_header"`
	TraceIDHeader   string   `yaml:"trace_id_header"`
	TagFormat       []string `yaml:"tag_format"`
}

// BodyPolicy holds request-body inspection rules (JSON bodies only).
type BodyPolicy struct {
	Enabled                 bool   `yaml:"enabled"`
	MaxJSONBodyBytes        int64  `yaml:"max_json_body_bytes"`
	TagsMode                string `yaml:"tags_mode"` // "ignore" | "strip" | "merge_allowlisted" | "overwrite"
	AllowedClientTagsPrefix string `yaml:"allowed_client_tags_prefix"`
}

// Observability holds logging, metrics, and health endpoint settings.
type Observability struct {
	LogLevel    string `yaml:"log_level"`
	MetricsPath string `yaml:"metrics_path"`
	HealthzPath string `yaml:"healthz_path"`
	ReadyzPath  string `yaml:"readyz_path"`
}

// Config is the top-level configuration document.
type Config struct {
	Server        Server        `yaml:"server"`
	OIDC          OIDC          `yaml:"oidc"`
	LiteLLM       LiteLLM       `yaml:"litellm"`
	Mapping       Mapping       `yaml:"mapping"`
	Headers       Headers       `yaml:"headers"`
	BodyPolicy    BodyPolicy    `yaml:"body_policy"`
	Observability Observability `yaml:"observability"`
}
