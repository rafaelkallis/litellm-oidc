package config

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
)

// EnvPrefix is the prefix for environment-variable overrides. Any config value
// may be overridden by LITELLM_OIDC_<SECTION>_<FIELD> (uppercase, sections and
// field names joined by underscores), e.g. LITELLM_OIDC_LITELLM_BASE_URL.
const EnvPrefix = "LITELLM_OIDC_"

// DefaultServiceAPIKeyEnv is the environment variable read for the LiteLLM
// service API key when litellm.service_api_key_env is not set.
const DefaultServiceAPIKeyEnv = "LITELLM_SERVICE_API_KEY"

// Load reads the YAML config file at path, applies environment-variable
// overrides, fills defaults for omitted values, resolves the LiteLLM service
// API key from the environment, and validates the result.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file: %w", err)
	}

	cfg := &Config{}
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true) // reject unknown keys so typos fail fast
	if err := dec.Decode(cfg); err != nil {
		return nil, fmt.Errorf("parse config file %s: %w", path, err)
	}

	cfg.applyDefaults()

	if err := applyEnvOverrides(cfg); err != nil {
		return nil, err
	}

	if err := cfg.resolveServiceAPIKey(); err != nil {
		return nil, err
	}

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validate config: %w", err)
	}
	return cfg, nil
}

// applyDefaults fills in sensible defaults for any value omitted from the
// config file and not set via environment override.
func (c *Config) applyDefaults() {
	if c.Server.ListenAddr == "" {
		c.Server.ListenAddr = ":8080"
	}
	if c.Server.ReadHeaderTimeout.Duration == 0 {
		c.Server.ReadHeaderTimeout.Duration = 5 * time.Second
	}
	if c.Server.StreamResponseTimeout.Duration == 0 {
		c.Server.StreamResponseTimeout.Duration = 300 * time.Second
	}
	if c.Server.MaxHeaderBytes == 0 {
		c.Server.MaxHeaderBytes = 32768
	}

	if c.OIDC.JWKSRefreshInterval.Duration == 0 {
		c.OIDC.JWKSRefreshInterval.Duration = 15 * time.Minute
	}
	if c.OIDC.JWKSMinRefreshCooldown.Duration == 0 {
		c.OIDC.JWKSMinRefreshCooldown.Duration = 10 * time.Second
	}

	if c.LiteLLM.ServiceAPIKeyEnv == "" {
		c.LiteLLM.ServiceAPIKeyEnv = DefaultServiceAPIKeyEnv
	}

	if c.Mapping.UserIDClaim == "" {
		c.Mapping.UserIDClaim = "sub"
	}
	if c.Mapping.EmailClaim == "" {
		c.Mapping.EmailClaim = "email"
	}
	if len(c.Mapping.ClientIDClaims) == 0 {
		c.Mapping.ClientIDClaims = []string{"azp", "client_id", "client"}
	}
	if c.Mapping.DefaultClientID == "" {
		c.Mapping.DefaultClientID = "unknown-client"
	}
	if c.Mapping.OrgIDClaim == "" {
		c.Mapping.OrgIDClaim = "org_id"
	}
	if c.Mapping.DefaultOrgID == "" {
		c.Mapping.DefaultOrgID = "default-org"
	}
	if c.Mapping.TeamIDClaim == "" {
		c.Mapping.TeamIDClaim = "teams"
	}
	if c.Mapping.DefaultTeamID == "" {
		c.Mapping.DefaultTeamID = "default-team"
	}
	if c.Mapping.ProjectHeader == "" {
		c.Mapping.ProjectHeader = "x-project-id"
	}
	if c.Mapping.DefaultProjectID == "" {
		c.Mapping.DefaultProjectID = "default-project"
	}
	if c.Mapping.MissingProjectPolicy == "" {
		c.Mapping.MissingProjectPolicy = "default"
	}

	if len(c.Headers.StripPrefixes) == 0 {
		c.Headers.StripPrefixes = []string{"x-litellm-"}
	}
	if c.Headers.EndUserIDHeader == "" {
		c.Headers.EndUserIDHeader = "x-litellm-end-user-id"
	}
	if c.Headers.MetadataHeader == "" {
		c.Headers.MetadataHeader = "x-litellm-spend-logs-metadata"
	}
	if c.Headers.TagsHeader == "" {
		c.Headers.TagsHeader = "x-litellm-tags"
	}
	if c.Headers.TraceIDHeader == "" {
		c.Headers.TraceIDHeader = "x-litellm-trace-id"
	}
	if len(c.Headers.TagFormat) == 0 {
		c.Headers.TagFormat = []string{
			"org:{org_id}",
			"team:{team_id}",
			"project:{project_id}",
			"client:{client_id}",
		}
	}
	if c.Headers.Governance.EnableMessageRedactionHeader == "" {
		c.Headers.Governance.EnableMessageRedactionHeader = "x-litellm-enable-message-redaction"
	}
	if c.Headers.Governance.TimeoutHeader == "" {
		c.Headers.Governance.TimeoutHeader = "x-litellm-timeout"
	}
	if c.Headers.Governance.NumRetriesHeader == "" {
		c.Headers.Governance.NumRetriesHeader = "x-litellm-num-retries"
	}

	if c.BodyPolicy.MaxJSONBodyBytes == 0 {
		c.BodyPolicy.MaxJSONBodyBytes = 4 * 1024 * 1024 // 4 MiB
	}
	if c.BodyPolicy.TagsMode == "" {
		c.BodyPolicy.TagsMode = "merge_allowlisted"
	}

	if c.Observability.LogLevel == "" {
		c.Observability.LogLevel = "info"
	}
	if c.Observability.MetricsPath == "" {
		c.Observability.MetricsPath = "/metrics"
	}
	if c.Observability.HealthzPath == "" {
		c.Observability.HealthzPath = "/healthz"
	}
	if c.Observability.ReadyzPath == "" {
		c.Observability.ReadyzPath = "/readyz"
	}
}

// resolveServiceAPIKey populates LiteLLM.ServiceAPIKey from the environment
// variable named by ServiceAPIKeyEnv, falling back to an inline value in the
// config file. Error messages are generic and never include secret values.
func (c *Config) resolveServiceAPIKey() error {
	if envName := strings.TrimSpace(c.LiteLLM.ServiceAPIKeyEnv); envName != "" {
		if v := os.Getenv(envName); v != "" {
			c.LiteLLM.ServiceAPIKey = v
			return nil
		}
	}
	if c.LiteLLM.InlineServiceAPIKey != "" {
		c.LiteLLM.ServiceAPIKey = c.LiteLLM.InlineServiceAPIKey
		return nil
	}
	return fmt.Errorf("litellm service API key is not configured: set the %s environment variable (or the variable named by litellm.service_api_key_env), or provide litellm.service_api_key in the config file", DefaultServiceAPIKeyEnv)
}

// applyEnvOverrides walks every scalar/slice/map field of the config and
// overrides it from the corresponding environment variable when that variable
// is set to a non-empty value. Nested blocks (e.g. headers.governance) are
// visited too, producing names like LITELLM_OIDC_HEADERS_GOVERNANCE_ENABLED.
func applyEnvOverrides(cfg *Config) error {
	return applyEnvOverridesStruct(reflect.ValueOf(cfg).Elem(), "")
}

// applyEnvOverridesStruct walks the fields of v, recursing into nested structs
// (except Duration, which is scalar-like). prefix is the underscore-joined yaml
// path of the fields above v; it is empty at the top level.
func applyEnvOverridesStruct(v reflect.Value, prefix string) error {
	t := v.Type()
	for i := 0; i < v.NumField(); i++ {
		field := t.Field(i)
		key := yamlKey(field)
		if key == "" {
			continue // e.g. ServiceAPIKey (yaml:"-")
		}
		path := key
		if prefix != "" {
			path = prefix + "_" + key
		}
		fv := v.Field(i)
		if fv.Kind() == reflect.Struct {
			if _, isDuration := fv.Interface().(Duration); !isDuration {
				if err := applyEnvOverridesStruct(fv, path); err != nil {
					return err
				}
				continue
			}
		}
		envName := EnvPrefix + strings.ToUpper(path)
		raw, ok := os.LookupEnv(envName)
		if !ok || raw == "" {
			continue
		}
		if err := setFromEnv(fv, raw); err != nil {
			return fmt.Errorf("env override %s: %w", envName, err)
		}
	}
	return nil
}

// yamlKey returns the yaml tag name of a struct field, or "" if the field is
// skipped (tag "-") or has no tag.
func yamlKey(field reflect.StructField) string {
	tag := field.Tag.Get("yaml")
	if tag == "-" || tag == "" {
		return ""
	}
	if idx := strings.Index(tag, ","); idx >= 0 {
		tag = tag[:idx]
	}
	return tag
}

// setFromEnv converts raw env text to the field's type. Lists accept
// comma-separated values; maps accept comma-separated key=value pairs.
func setFromEnv(field reflect.Value, raw string) error {
	// Duration is a struct wrapping time.Duration; handle it first.
	if _, ok := field.Interface().(Duration); ok {
		v, err := time.ParseDuration(raw)
		if err != nil {
			return fmt.Errorf("expected duration (e.g. \"15m\"), got %q", raw)
		}
		field.Set(reflect.ValueOf(Duration{Duration: v}))
		return nil
	}
	switch field.Kind() {
	case reflect.String:
		field.SetString(raw)
	case reflect.Bool:
		v, err := strconv.ParseBool(raw)
		if err != nil {
			return fmt.Errorf("expected boolean, got %q", raw)
		}
		field.SetBool(v)
	case reflect.Int:
		v, err := strconv.Atoi(raw)
		if err != nil {
			return fmt.Errorf("expected integer, got %q", raw)
		}
		field.SetInt(int64(v))
	case reflect.Int64:
		if _, isDuration := field.Interface().(Duration); isDuration {
			v, err := time.ParseDuration(raw)
			if err != nil {
				return fmt.Errorf("expected duration (e.g. \"15m\"), got %q", raw)
			}
			field.Set(reflect.ValueOf(Duration{Duration: v}))
			return nil
		}
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return fmt.Errorf("expected integer, got %q", raw)
		}
		field.SetInt(v)
	case reflect.Slice:
		if field.Type().Elem().Kind() != reflect.String {
			return fmt.Errorf("unsupported list type %s", field.Type())
		}
		parts := strings.Split(raw, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		field.Set(reflect.ValueOf(out))
	case reflect.Map:
		if field.Type().Key().Kind() != reflect.String || field.Type().Elem().Kind() != reflect.Slice {
			return fmt.Errorf("unsupported map type %s", field.Type())
		}
		out := map[string][]string{}
		for _, pair := range strings.Split(raw, ",") {
			k, v, found := strings.Cut(strings.TrimSpace(pair), "=")
			if !found || k == "" {
				return fmt.Errorf("expected key=value pairs, got %q", raw)
			}
			out[k] = strings.Split(v, ":")
		}
		field.Set(reflect.ValueOf(out))
	default:
		return fmt.Errorf("unsupported field type %s", field.Kind())
	}
	return nil
}

// Validate checks cross-field consistency and required values, returning
// clear errors. It must not print secret values.
func (c *Config) Validate() error {
	var errs []string
	addf := func(format string, args ...interface{}) {
		errs = append(errs, fmt.Sprintf(format, args...))
	}

	// server
	if c.Server.ListenAddr == "" {
		addf("server.listen_addr must not be empty")
	}
	if c.Server.ReadHeaderTimeout.Duration < 0 {
		addf("server.read_header_timeout must be non-negative")
	}
	if c.Server.StreamResponseTimeout.Duration <= 0 {
		addf("server.stream_response_timeout must be positive")
	}
	if c.Server.MaxHeaderBytes <= 0 {
		addf("server.max_header_bytes must be positive")
	}

	// oidc
	if c.OIDC.IssuerURL == "" && c.OIDC.JWKSURL == "" {
		addf("oidc.issuer_url or oidc.jwks_url must be set")
	}
	for _, u := range []string{c.OIDC.IssuerURL, c.OIDC.JWKSURL} {
		if u == "" {
			continue
		}
		parsed, err := url.Parse(u)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			addf("oidc URL %q must be a valid http(s) URL", u)
		}
	}
	if len(c.OIDC.Audiences) == 0 {
		addf("oidc.audiences must contain at least one audience")
	}
	if c.OIDC.JWKSRefreshInterval.Duration <= 0 {
		addf("oidc.jwks_refresh_interval must be positive")
	}
	if c.OIDC.JWKSMinRefreshCooldown.Duration < 0 {
		addf("oidc.jwks_min_refresh_cooldown must be non-negative")
	}

	// litellm
	if c.LiteLLM.BaseURL == "" {
		addf("litellm.base_url must not be empty")
	} else if parsed, err := url.Parse(c.LiteLLM.BaseURL); err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		addf("litellm.base_url %q must be a valid http(s) URL", c.LiteLLM.BaseURL)
	}
	for _, p := range c.LiteLLM.BlockedPathPrefixes {
		if !strings.HasPrefix(p, "/") {
			addf("litellm.blocked_path_prefixes entry %q must start with \"/\"", p)
		}
	}

	// mapping
	if c.Mapping.UserIDClaim == "" {
		addf("mapping.user_id_claim must not be empty")
	}
	switch c.Mapping.MissingProjectPolicy {
	case "default", "reject":
	default:
		addf("mapping.missing_project_policy must be \"default\" or \"reject\", got %q", c.Mapping.MissingProjectPolicy)
	}

	// headers
	for _, h := range c.Headers.StripPrefixes {
		if h == "" {
			addf("headers.strip_prefixes entries must not be empty")
		}
	}
	for name, header := range map[string]string{
		"end_user_id_header": c.Headers.EndUserIDHeader,
		"metadata_header":    c.Headers.MetadataHeader,
		"tags_header":        c.Headers.TagsHeader,
		"trace_id_header":    c.Headers.TraceIDHeader,
	} {
		if header == "" {
			addf("headers.%s must not be empty", name)
		}
	}
	if c.Headers.Governance.NumRetries < 0 {
		addf("headers.governance.num_retries must be non-negative")
	}
	if _, _, err := c.Headers.Governance.TimeoutSeconds(); err != nil {
		addf("headers.governance.timeout %s", err)
	}
	for name, header := range map[string]string{
		"enable_message_redaction_header": c.Headers.Governance.EnableMessageRedactionHeader,
		"timeout_header":                  c.Headers.Governance.TimeoutHeader,
		"num_retries_header":              c.Headers.Governance.NumRetriesHeader,
	} {
		if header == "" {
			addf("headers.governance.%s must not be empty", name)
		}
	}

	// body_policy
	switch c.BodyPolicy.TagsMode {
	case "ignore", "strip", "merge_allowlisted", "overwrite":
	default:
		addf("body_policy.tags_mode must be one of \"ignore\", \"strip\", \"merge_allowlisted\", \"overwrite\", got %q", c.BodyPolicy.TagsMode)
	}
	if c.BodyPolicy.MaxJSONBodyBytes < 0 {
		addf("body_policy.max_json_body_bytes must be non-negative")
	}

	// observability
	switch c.Observability.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		addf("observability.log_level must be one of \"debug\", \"info\", \"warn\", \"error\", got %q", c.Observability.LogLevel)
	}
	paths := map[string]string{
		"metrics_path": c.Observability.MetricsPath,
		"healthz_path": c.Observability.HealthzPath,
		"readyz_path":  c.Observability.ReadyzPath,
	}
	for name, p := range paths {
		if !strings.HasPrefix(p, "/") {
			addf("observability.%s %q must start with \"/\"", name, p)
		}
	}
	if c.Observability.MetricsPath == c.Observability.HealthzPath ||
		c.Observability.MetricsPath == c.Observability.ReadyzPath ||
		c.Observability.HealthzPath == c.Observability.ReadyzPath {
		addf("observability.metrics_path, healthz_path and readyz_path must be distinct")
	}

	if len(errs) > 0 {
		return fmt.Errorf("invalid configuration: %s", strings.Join(errs, "; "))
	}
	return nil
}

// ReloadOnSIGHUP blocks until ctx is cancelled, reloading the configuration
// from path on every SIGHUP. On each successful reload it invokes onChange
// with the new *Config; on failure it invokes onError (if non-nil) with the
// error and keeps the previously loaded configuration in effect. Returns the
// process-exit signal if SIGINT/SIGTERM is received, or ctx.Err() on
// cancellation.
func ReloadOnSIGHUP(ctx context.Context, path string, onChange func(*Config), onError func(error)) error {
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigs)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case sig := <-sigs:
			if sig != syscall.SIGHUP {
				return nil
			}
			cfg, err := Load(path)
			if err != nil {
				if onError != nil {
					onError(fmt.Errorf("reload config after SIGHUP: %w", err))
				}
				continue
			}
			onChange(cfg)
		}
	}
}
