package server_test

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/rafaelkallis/litellm-oidc/internal/bodypolicy"
	"github.com/rafaelkallis/litellm-oidc/internal/config"
	"github.com/rafaelkallis/litellm-oidc/internal/headers"
	"github.com/rafaelkallis/litellm-oidc/internal/mapping"
	"github.com/rafaelkallis/litellm-oidc/internal/obs"
	"github.com/rafaelkallis/litellm-oidc/internal/oidc"
	"github.com/rafaelkallis/litellm-oidc/internal/proxy"
	"github.com/rafaelkallis/litellm-oidc/internal/server"
	"github.com/rafaelkallis/litellm-oidc/internal/testutil"
)

// harness wires the full companion pipeline (oidc validator -> server ->
// streaming proxy) against a mock OIDC issuer and a mock LiteLLM upstream,
// driven by a real config.Load of a generated YAML file — the same wiring
// main.go performs.
type harness struct {
	t          *testing.T
	oidcMock   *testutil.MockOIDCServer
	litellm    *testutil.MockLiteLLM
	srv        *httptest.Server
	validator  *oidc.Validator
	o          *obs.Obs
	reg        *prometheus.Registry
	cfgPath    string
	server     *server.Server
	serviceKey string
	// logs captures everything the pipeline's slog logger emits,
	// including the per-request access-log lines (TC-OBS-01).
	logs *testutil.LogCapture
}

const (
	testIssuer  = "https://auth.example.com"
	testAud     = "litellm-gateway"
	testSub     = "user-123"
	testService = "sk-test-service-key"
)

// newHarness starts the mocks, loads a config from YAML, and builds the
// full pipeline. The validator's initial JWKS load happens in the
// background, so callers get a ready server (waitReady polls /readyz).
func newHarness(t *testing.T, mutate func(yaml string) string) *harness {
	t.Helper()

	h := &harness{t: t, serviceKey: testService}
	h.oidcMock = testutil.MustNewMockOIDCServer(nil)
	h.litellm = testutil.NewMockLiteLLM()

	h.cfgPath = h.writeConfig(mutate)

	cfg, err := config.Load(h.cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	h.validator = oidc.New(t.Context(), oidc.Options{
		IssuerURL:              cfg.OIDC.IssuerURL,
		JWKSURL:                cfg.OIDC.JWKSURL,
		Audiences:              cfg.OIDC.Audiences,
		JWKSRefreshInterval:    cfg.OIDC.JWKSRefreshInterval.Duration,
		JWKSMinRefreshCooldown: cfg.OIDC.JWKSMinRefreshCooldown.Duration,
	}, testLogger())
	t.Cleanup(h.validator.Close)

	h.reg = prometheus.NewRegistry()
	h.o = obs.New(h.reg, nil)

	fwd, err := proxy.New(proxy.Options{
		BaseURL:               cfg.LiteLLM.BaseURL,
		StreamResponseTimeout: cfg.Server.StreamResponseTimeout.Duration,
	})
	if err != nil {
		t.Fatalf("build proxy: %v", err)
	}

	rc := buildRuntimeConfig(cfg, h.validator)
	h.logs = testutil.NewLogCapture()
	pipeLogger := slog.New(h.logs.NewJSONHandler(slog.LevelDebug))
	h.server = server.New(rc, fwd, h.o, server.Options{
		BlockedPathPrefixes: cfg.LiteLLM.BlockedPathPrefixes,
		HealthzPath:         cfg.Observability.HealthzPath,
		ReadyzPath:          cfg.Observability.ReadyzPath,
		MetricsPath:         cfg.Observability.MetricsPath,
		Logger:              pipeLogger,
	})
	h.srv = httptest.NewServer(h.o.Middleware(h.server))
	t.Cleanup(h.srv.Close)
	t.Cleanup(h.litellm.Close)
	t.Cleanup(h.oidcMock.Close)
	return h
}

// writeConfig generates a config file pointing at the mocks. mutate may
// transform the YAML text (e.g. to change policies or timeouts).
func (h *harness) writeConfig(mutate func(string) string) string {
	h.t.Helper()
	yaml := fmt.Sprintf(`
server:
  listen_addr: "127.0.0.1:0"
  read_header_timeout: "5s"
  stream_response_timeout: "300s"

oidc:
  issuer_url: %q
  audiences: [%q]
  jwks_refresh_interval: "15m"
  jwks_min_refresh_cooldown: "1s"

litellm:
  base_url: %q
  service_api_key: %q
  blocked_path_prefixes:
    - "/ui"
    - "/key/"
    - "/user/"
    - "/team/"
    - "/organization/"
    - "/global/"
    - "/spend/"
    - "/config/"

mapping:
  user_id_claim: "sub"
  email_claim: "email"
  client_id_claims: ["azp", "client_id"]
  default_client_id: "unknown-client"
  org_id_claim: "org_id"
  default_org_id: "default-org"
  team_id_claim: "teams"
  default_team_id: "default-team"
  project_header: "x-project-id"
  default_project_id: "default-project"
  missing_project_policy: "default"

headers:
  strip_prefixes: ["x-litellm-"]
  end_user_id_header: "x-litellm-end-user-id"
  metadata_header: "x-litellm-spend-logs-metadata"
  tags_header: "x-litellm-tags"
  trace_id_header: "x-litellm-trace-id"
  tag_format:
    - "org:{org_id}"
    - "team:{team_id}"
    - "project:{project_id}"
    - "client:{client_id}"

body_policy:
  enabled: true
  max_json_body_bytes: 1048576
  tags_mode: "overwrite"
  allowed_client_tags_prefix: "custom:"

observability:
  log_level: "info"
  metrics_path: "/metrics"
  healthz_path: "/healthz"
  readyz_path: "/readyz"
`, h.oidcMock.URL(), testAud, h.litellm.URL(), testService)
	if mutate != nil {
		yaml = mutate(yaml)
	}
	path := filepath.Join(h.t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		h.t.Fatalf("write config: %v", err)
	}
	return path
}

// waitReady blocks until /readyz returns 200 (the JWKS initial load is
// asynchronous) or the test times out.
func (h *harness) waitReady() {
	h.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := h.srv.Client().Get(h.srv.URL + "/readyz")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	h.t.Fatal("server did not become ready within 5s")
}

// mintToken mints a valid token signed by the mock issuer's key.
func (h *harness) mintToken(extra map[string]any) string {
	h.t.Helper()
	return h.oidcMock.MustMintTokenFor("", testutil.TokenOptions{
		Issuer:   h.oidcMock.URL(),
		Audience: []string{testAud},
		Subject:  testSub,
		Extra:    extra,
	})
}

// buildRuntimeConfig mirrors cmd/companion/main.go's config conversion.
func buildRuntimeConfig(c *config.Config, validator *oidc.Validator) *server.RuntimeConfig {
	policy, err := bodypolicy.New(bodypolicy.Options{
		Enabled:                 c.BodyPolicy.Enabled,
		Mode:                    bodypolicy.Mode(c.BodyPolicy.TagsMode),
		AllowedClientTagsPrefix: c.BodyPolicy.AllowedClientTagsPrefix,
		MaxJSONBodyBytes:        c.BodyPolicy.MaxJSONBodyBytes,
	})
	if err != nil {
		panic(err)
	}
	return &server.RuntimeConfig{
		Validator: validator,
		Headers: headers.New(headers.Options{
			StripPrefixes:                c.Headers.StripPrefixes,
			EndUserIDHeader:              c.Headers.EndUserIDHeader,
			MetadataHeader:               c.Headers.MetadataHeader,
			TagsHeader:                   c.Headers.TagsHeader,
			TraceIDHeader:                c.Headers.TraceIDHeader,
			TagFormat:                    c.Headers.TagFormat,
			Governance:                   governanceOptions(c.Headers.Governance),
			EnableMessageRedactionHeader: c.Headers.Governance.EnableMessageRedactionHeader,
			TimeoutHeader:                c.Headers.Governance.TimeoutHeader,
			NumRetriesHeader:             c.Headers.Governance.NumRetriesHeader,
		}, c.LiteLLM.ServiceAPIKey, nil),
		BodyPolicy: policy,
		MappingOptions: mapping.Options{
			UserIDClaim:          c.Mapping.UserIDClaim,
			EmailClaim:           c.Mapping.EmailClaim,
			ClientIDClaims:       c.Mapping.ClientIDClaims,
			DefaultClientID:      c.Mapping.DefaultClientID,
			OrgIDClaim:           c.Mapping.OrgIDClaim,
			DefaultOrgID:         c.Mapping.DefaultOrgID,
			TeamIDClaim:          c.Mapping.TeamIDClaim,
			DefaultTeamID:        c.Mapping.DefaultTeamID,
			ProjectHeader:        c.Mapping.ProjectHeader,
			DefaultProjectID:     c.Mapping.DefaultProjectID,
			MissingProjectPolicy: c.Mapping.MissingProjectPolicy,
			AllowedProjectsByOrg: c.Mapping.AllowedProjectsByOrg,
		},
		TagFormat:         c.Headers.TagFormat,
		TraceIDHeaderName: c.Headers.TraceIDHeader,
	}
}

// governanceOptions mirrors cmd/companion/main.go's config conversion.
func governanceOptions(g config.Governance) headers.Governance {
	if !g.Enabled {
		return headers.Governance{}
	}
	var out headers.Governance
	if g.MessageRedaction {
		enabled := true
		out.EnableMessageRedaction = &enabled
	}
	seconds, ok, err := g.TimeoutSeconds()
	if err != nil {
		panic("harness: invalid governance timeout: " + err.Error())
	}
	if ok {
		out.Timeout = seconds
	}
	if g.NumRetries > 0 {
		retries := g.NumRetries
		out.NumRetries = &retries
	}
	return out
}

// testLogger returns a quiet logger for the validator (tests assert via
// HTTP responses and metrics, not log output).
func testLogger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(io.Discard, nil))
}

// accessEntries returns the access lines (msg == "access") captured so far.
// The access entry is emitted at request end, which for a fully-buffered
// response can land after the client has already read the last body byte,
// so tests must not assert on it synchronously — use waitForAccessLines.
func (h *harness) accessEntries() []testutil.LogEntry {
	h.t.Helper()
	var access []testutil.LogEntry
	for _, e := range h.logs.MustEntries(h.t) {
		if msg, _ := e.Field("msg"); msg == "access" {
			access = append(access, e)
		}
	}
	return access
}

// waitForAccessLines polls the log capture until at least n access lines
// have appeared (or fails after 2s). See accessEntries for why the line can
// lag the client-visible response.
func (h *harness) waitForAccessLines(n int) []testutil.LogEntry {
	h.t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		access := h.accessEntries()
		if len(access) >= n {
			return access
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("only %d access lines after 2s, want >= %d (all entries: %v)",
				len(access), n, h.logs.MustEntries(h.t))
		}
		time.Sleep(5 * time.Millisecond)
	}
}
