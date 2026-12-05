package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// setenv sets env vars for the duration of the test and cleans up afterwards.
func setenv(t *testing.T, kv map[string]string) {
	t.Helper()
	for k, v := range kv {
		t.Setenv(k, v)
	}
}

// writeConfig writes a YAML file and returns its path.
func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

const validYAML = `
server:
  listen_addr: ":9090"
  read_header_timeout: "3s"
  stream_response_timeout: "120s"
  max_header_bytes: 16384

oidc:
  issuer_url: "https://auth.example.com"
  jwks_url: "https://auth.example.com/.well-known/jwks.json"
  audiences: ["litellm-gateway"]
  jwks_refresh_interval: "5m"
  jwks_min_refresh_cooldown: "5s"

litellm:
  base_url: "http://litellm.internal:4000"
  service_api_key_env: "LITELLM_SERVICE_API_KEY"
  blocked_path_prefixes: ["/ui", "/key/"]

mapping:
  user_id_claim: "sub"
  email_claim: "email"
  client_id_claims: ["azp", "client_id"]
  default_client_id: "unknown-client"
  org_id_claim: "org_id"
  default_org_id: "org-a"
  team_id_claim: "teams"
  default_team_id: "team-a"
  project_header: "x-project-id"
  default_project_id: "proj-a"
  missing_project_policy: "default"
  allowed_projects_by_org:
    org-a: ["proj-a", "proj-b"]

headers:
  strip_prefixes: ["x-litellm-"]
  end_user_id_header: "x-litellm-end-user-id"
  metadata_header: "x-litellm-spend-logs-metadata"
  tags_header: "x-litellm-tags"
  trace_id_header: "x-litellm-trace-id"
  tag_format:
    - "org:{org_id}"
    - "team:{team_id}"

body_policy:
  enabled: true
  max_json_body_bytes: 1048576
  tags_mode: "merge_allowlisted"
  allowed_client_tags_prefix: "custom:"

observability:
  log_level: "debug"
  metrics_path: "/metrics"
  healthz_path: "/healthz"
  readyz_path: "/readyz"
`

func TestLoadValidFile(t *testing.T) {
	setenv(t, map[string]string{"LITELLM_SERVICE_API_KEY": "test-secret-value"})
	path := writeConfig(t, validYAML)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if cfg.Server.ListenAddr != ":9090" {
		t.Errorf("ListenAddr = %q, want :9090", cfg.Server.ListenAddr)
	}
	if cfg.Server.ReadHeaderTimeout.Duration != 3*time.Second {
		t.Errorf("ReadHeaderTimeout = %v, want 3s", cfg.Server.ReadHeaderTimeout.Duration)
	}
	if cfg.Server.StreamResponseTimeout.Duration != 120*time.Second {
		t.Errorf("StreamResponseTimeout = %v, want 120s", cfg.Server.StreamResponseTimeout.Duration)
	}
	if cfg.Server.MaxHeaderBytes != 16384 {
		t.Errorf("MaxHeaderBytes = %d, want 16384", cfg.Server.MaxHeaderBytes)
	}
	if cfg.OIDC.JWKSRefreshInterval.Duration != 5*time.Minute {
		t.Errorf("JWKSRefreshInterval = %v, want 5m", cfg.OIDC.JWKSRefreshInterval.Duration)
	}
	if len(cfg.OIDC.Audiences) != 1 || cfg.OIDC.Audiences[0] != "litellm-gateway" {
		t.Errorf("Audiences = %v, want [litellm-gateway]", cfg.OIDC.Audiences)
	}
	if cfg.LiteLLM.BaseURL != "http://litellm.internal:4000" {
		t.Errorf("BaseURL = %q", cfg.LiteLLM.BaseURL)
	}
	if cfg.LiteLLM.ServiceAPIKey != "test-secret-value" {
		t.Errorf("ServiceAPIKey not resolved from env")
	}
	if cfg.Mapping.AllowedProjectsByOrg["org-a"][0] != "proj-a" {
		t.Errorf("AllowedProjectsByOrg not parsed")
	}
	if cfg.Headers.TagFormat[0] != "org:{org_id}" {
		t.Errorf("TagFormat = %v", cfg.Headers.TagFormat)
	}
	if !cfg.BodyPolicy.Enabled || cfg.BodyPolicy.MaxJSONBodyBytes != 1048576 {
		t.Errorf("BodyPolicy = %+v", cfg.BodyPolicy)
	}
	if cfg.Observability.LogLevel != "debug" {
		t.Errorf("LogLevel = %q", cfg.Observability.LogLevel)
	}
}

func TestLoadDefaults(t *testing.T) {
	setenv(t, map[string]string{"LITELLM_SERVICE_API_KEY": "test-k"})
	path := writeConfig(t, `
oidc:
  issuer_url: "https://auth.example.com"
  audiences: ["aud"]
litellm:
  base_url: "http://litellm:4000"
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	checks := []struct {
		name string
		got  interface{}
		want interface{}
	}{
		{"listen_addr", cfg.Server.ListenAddr, ":8080"},
		{"read_header_timeout", cfg.Server.ReadHeaderTimeout.Duration, 5 * time.Second},
		{"stream_response_timeout", cfg.Server.StreamResponseTimeout.Duration, 300 * time.Second},
		{"max_header_bytes", cfg.Server.MaxHeaderBytes, 32768},
		{"jwks_refresh_interval", cfg.OIDC.JWKSRefreshInterval.Duration, 15 * time.Minute},
		{"jwks_min_refresh_cooldown", cfg.OIDC.JWKSMinRefreshCooldown.Duration, 10 * time.Second},
		{"service_api_key_env", cfg.LiteLLM.ServiceAPIKeyEnv, "LITELLM_SERVICE_API_KEY"},
		{"user_id_claim", cfg.Mapping.UserIDClaim, "sub"},
		{"client_id_claims", cfg.Mapping.ClientIDClaims, []string{"azp", "client_id", "client"}},
		{"default_client_id", cfg.Mapping.DefaultClientID, "unknown-client"},
		{"default_org_id", cfg.Mapping.DefaultOrgID, "default-org"},
		{"default_team_id", cfg.Mapping.DefaultTeamID, "default-team"},
		{"project_header", cfg.Mapping.ProjectHeader, "x-project-id"},
		{"missing_project_policy", cfg.Mapping.MissingProjectPolicy, "default"},
		{"strip_prefixes", cfg.Headers.StripPrefixes, []string{"x-litellm-"}},
		{"end_user_id_header", cfg.Headers.EndUserIDHeader, "x-litellm-end-user-id"},
		{"metadata_header", cfg.Headers.MetadataHeader, "x-litellm-spend-logs-metadata"},
		{"tags_header", cfg.Headers.TagsHeader, "x-litellm-tags"},
		{"trace_id_header", cfg.Headers.TraceIDHeader, "x-litellm-trace-id"},
		{"tag_format", cfg.Headers.TagFormat, []string{"org:{org_id}", "team:{team_id}", "project:{project_id}", "client:{client_id}"}},
		{"max_json_body_bytes", cfg.BodyPolicy.MaxJSONBodyBytes, int64(4194304)},
		{"tags_mode", cfg.BodyPolicy.TagsMode, "merge_allowlisted"},
		{"log_level", cfg.Observability.LogLevel, "info"},
		{"metrics_path", cfg.Observability.MetricsPath, "/metrics"},
		{"healthz_path", cfg.Observability.HealthzPath, "/healthz"},
		{"readyz_path", cfg.Observability.ReadyzPath, "/readyz"},
	}
	for _, c := range checks {
		if !reflect.DeepEqual(c.got, c.want) {
			t.Errorf("%s = %v, want %v", c.name, c.got, c.want)
		}
	}
}

func TestLoadEnvOverrides(t *testing.T) {
	setenv(t, map[string]string{
		"LITELLM_SERVICE_API_KEY":                     "k",
		"LITELLM_OIDC_SERVER_LISTEN_ADDR":             ":7070",
		"LITELLM_OIDC_SERVER_MAX_HEADER_BYTES":        "65536",
		"LITELLM_OIDC_SERVER_STREAM_RESPONSE_TIMEOUT": "60s",
		"LITELLM_OIDC_LITELLM_BASE_URL":               "http://other:4000",
		"LITELLM_OIDC_LITELLM_BLOCKED_PATH_PREFIXES":  "/ui,/key/, /admin/",
		"LITELLM_OIDC_MAPPING_MISSING_PROJECT_POLICY": "reject",
		"LITELLM_OIDC_BODY_POLICY_ENABLED":            "true",
		"LITELLM_OIDC_BODY_POLICY_TAGS_MODE":          "overwrite",
		"LITELLM_OIDC_OBSERVABILITY_LOG_LEVEL":        "warn",
		"LITELLM_OIDC_OIDC_AUDIENCES":                 "aud1,aud2",
	})
	path := writeConfig(t, `
oidc:
  issuer_url: "https://auth.example.com"
  audiences: ["original"]
litellm:
  base_url: "http://original:4000"
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if cfg.Server.ListenAddr != ":7070" {
		t.Errorf("ListenAddr = %q, want :7070", cfg.Server.ListenAddr)
	}
	if cfg.Server.MaxHeaderBytes != 65536 {
		t.Errorf("MaxHeaderBytes = %d, want 65536", cfg.Server.MaxHeaderBytes)
	}
	if cfg.Server.StreamResponseTimeout.Duration != 60*time.Second {
		t.Errorf("StreamResponseTimeout = %v, want 60s", cfg.Server.StreamResponseTimeout.Duration)
	}
	if cfg.LiteLLM.BaseURL != "http://other:4000" {
		t.Errorf("BaseURL = %q, want override", cfg.LiteLLM.BaseURL)
	}
	if len(cfg.LiteLLM.BlockedPathPrefixes) != 3 || cfg.LiteLLM.BlockedPathPrefixes[2] != "/admin/" {
		t.Errorf("BlockedPathPrefixes = %v", cfg.LiteLLM.BlockedPathPrefixes)
	}
	if cfg.Mapping.MissingProjectPolicy != "reject" {
		t.Errorf("MissingProjectPolicy = %q", cfg.Mapping.MissingProjectPolicy)
	}
	if !cfg.BodyPolicy.Enabled || cfg.BodyPolicy.TagsMode != "overwrite" {
		t.Errorf("BodyPolicy = %+v", cfg.BodyPolicy)
	}
	if cfg.Observability.LogLevel != "warn" {
		t.Errorf("LogLevel = %q", cfg.Observability.LogLevel)
	}
	if len(cfg.OIDC.Audiences) != 2 || cfg.OIDC.Audiences[0] != "aud1" {
		t.Errorf("Audiences = %v", cfg.OIDC.Audiences)
	}
}

func TestLoadInvalidFile(t *testing.T) {
	setenv(t, map[string]string{"LITELLM_SERVICE_API_KEY": "test-k"})

	t.Run("malformed yaml", func(t *testing.T) {
		path := writeConfig(t, "server: [unclosed")
		if _, err := Load(path); err == nil {
			t.Error("expected error for malformed YAML")
		}
	})

	t.Run("unknown key", func(t *testing.T) {
		path := writeConfig(t, "server:\n  listen_adddr: \":8080\"\noidc:\n  issuer_url: \"https://a\"\n  audiences: [\"x\"]\nlitellm:\n  base_url: \"http://b\"\n")
		if _, err := Load(path); err == nil {
			t.Error("expected error for unknown config key")
		}
	})

	t.Run("invalid duration", func(t *testing.T) {
		path := writeConfig(t, "server:\n  read_header_timeout: \"not-a-duration\"\noidc:\n  issuer_url: \"https://a\"\n  audiences: [\"x\"]\nlitellm:\n  base_url: \"http://b\"\n")
		if _, err := Load(path); err == nil {
			t.Error("expected error for invalid duration")
		}
	})

	t.Run("validation failures", func(t *testing.T) {
		path := writeConfig(t, "litellm:\n  base_url: \"not a url\"\n")
		_, err := Load(path)
		if err == nil {
			t.Fatal("expected validation error")
		}
		// error should mention the offending section, not any secret
		if got := err.Error(); !containsAny(got, "litellm.base_url", "oidc") {
			t.Errorf("error message unclear: %v", err)
		}
	})

	t.Run("bad env override type", func(t *testing.T) {
		t.Setenv("LITELLM_OIDC_SERVER_MAX_HEADER_BYTES", "abc")
		path := writeConfig(t, "oidc:\n  issuer_url: \"https://a\"\n  audiences: [\"x\"]\nlitellm:\n  base_url: \"http://b\"\n")
		if _, err := Load(path); err == nil {
			t.Error("expected error for non-integer env override")
		}
	})
}

func TestLoadMissingServiceAPIKey(t *testing.T) {
	// Ensure neither the default nor a custom env var is set.
	os.Unsetenv("LITELLM_SERVICE_API_KEY")
	os.Unsetenv("MY_CUSTOM_KEY_ENV")

	path := writeConfig(t, `
oidc:
  issuer_url: "https://auth.example.com"
  audiences: ["aud"]
litellm:
  base_url: "http://litellm:4000"
  service_api_key_env: "MY_CUSTOM_KEY_ENV"
`)
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error when service API key env is unset")
	}
	if containsAny(err.Error(), "test-secret", "test-k") {
		t.Errorf("error message must not contain secret values: %v", err)
	}
}

func TestLoadInlineServiceAPIKey(t *testing.T) {
	os.Unsetenv("LITELLM_SERVICE_API_KEY")
	path := writeConfig(t, `
oidc:
  issuer_url: "https://auth.example.com"
  audiences: ["aud"]
litellm:
  base_url: "http://litellm:4000"
  service_api_key: "inline-key"
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LiteLLM.ServiceAPIKey != "inline-key" {
		t.Errorf("ServiceAPIKey = %q, want inline-key", cfg.LiteLLM.ServiceAPIKey)
	}
}

func TestValidateInvalid(t *testing.T) {
	cases := []func(*Config){
		func(c *Config) { c.OIDC.Audiences = nil },
		func(c *Config) { c.OIDC.IssuerURL = ""; c.OIDC.JWKSURL = "" },
		func(c *Config) { c.OIDC.IssuerURL = "not-a-url" },
		func(c *Config) { c.LiteLLM.BaseURL = "" },
		func(c *Config) { c.Mapping.MissingProjectPolicy = "bogus" },
		func(c *Config) { c.BodyPolicy.TagsMode = "bogus" },
		func(c *Config) { c.Observability.LogLevel = "verbose" },
		func(c *Config) { c.Observability.ReadyzPath = "/metrics" }, // duplicate path
		func(c *Config) { c.LiteLLM.BlockedPathPrefixes = []string{"ui"} },
	}
	for i, mutate := range cases {
		setenv(t, map[string]string{"LITELLM_SERVICE_API_KEY": "test-k"})
		cfg, err := Load(writeConfig(t, `
oidc:
  issuer_url: "https://auth.example.com"
  audiences: ["aud"]
litellm:
  base_url: "http://litellm:4000"
`))
		if err != nil {
			t.Fatalf("case %d: Load: %v", i, err)
		}
		mutate(cfg)
		if err := cfg.Validate(); err == nil {
			t.Errorf("case %d: expected validation error", i)
		}
	}
}

func TestReloadOnSIGHUP(t *testing.T) {
	setenv(t, map[string]string{"LITELLM_SERVICE_API_KEY": "test-k"})
	path := writeConfig(t, `
oidc:
  issuer_url: "https://auth.example.com"
  audiences: ["aud"]
litellm:
  base_url: "http://first:4000"
`)

	if _, err := Load(path); err != nil {
		t.Fatalf("initial Load: %v", err)
	}

	// Simulate a successful reload by calling Load again after "modifying"
	// the file's logical content via env override.
	t.Setenv("LITELLM_OIDC_LITELLM_BASE_URL", "http://second:4000")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("reload Load: %v", err)
	}
	if cfg.LiteLLM.BaseURL != "http://second:4000" {
		t.Errorf("BaseURL = %q, want http://second:4000", cfg.LiteLLM.BaseURL)
	}

	// ReloadOnSIGHUP with a cancelled context must return promptly with a
	// context error rather than blocking forever.
	ctx := context.Background()
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := ReloadOnSIGHUP(ctx, path, func(*Config) {}, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("ReloadOnSIGHUP cancelled = %v, want context.Canceled", err)
	}
}

func containsAny(s string, substrings ...string) bool {
	for _, sub := range substrings {
		if len(sub) != 0 && len(s) >= len(sub) {
			for i := 0; i+len(sub) <= len(s); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
		}
	}
	return false
}
