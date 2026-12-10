// Command companion is the entrypoint for litellm-oidc, the OIDC
// authenticating streaming reverse proxy in front of LiteLLM Proxy.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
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
)

func main() {
	if err := run(); err != nil {
		slog.Error("companion exited with error", "error", err)
		os.Exit(1)
	}
}

func run() error {
	configPath := flag.String("config", "config.yaml", "path to the YAML configuration file")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}

	logger := newLogger(cfg.Observability.LogLevel)
	slog.SetDefault(logger)
	logger.Info("litellm-oidc starting",
		"listen_addr", cfg.Server.ListenAddr,
		"litellm_base_url", cfg.LiteLLM.BaseURL,
		"config_path", *configPath,
	)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Observability: fresh registry, companion metrics, metrics handler.
	reg := prometheus.NewRegistry()
	o := obs.New(reg, logger)

	// OIDC validator: starts its JWKS cache (initial load + background
	// refresh) immediately; /readyz flips once the initial load succeeds.
	validator := oidc.New(ctx, oidc.Options{
		IssuerURL:              cfg.OIDC.IssuerURL,
		JWKSURL:                cfg.OIDC.JWKSURL,
		Audiences:              cfg.OIDC.Audiences,
		JWKSRefreshInterval:    cfg.OIDC.JWKSRefreshInterval.Duration,
		JWKSMinRefreshCooldown: cfg.OIDC.JWKSMinRefreshCooldown.Duration,
	}, logger)
	defer validator.Close()

	fwd, err := proxy.New(proxy.Options{
		BaseURL:               cfg.LiteLLM.BaseURL,
		StreamResponseTimeout: cfg.Server.StreamResponseTimeout.Duration,
		Logger:                logger,
	})
	if err != nil {
		return err
	}

	srv := server.New(buildRuntimeConfig(cfg, validator, logger), fwd, o, server.Options{
		BlockedPathPrefixes: cfg.LiteLLM.BlockedPathPrefixes,
		HealthzPath:         cfg.Observability.HealthzPath,
		ReadyzPath:          cfg.Observability.ReadyzPath,
		MetricsPath:         cfg.Observability.MetricsPath,
		Logger:              logger,
	})

	httpServer := &http.Server{
		Addr:              cfg.Server.ListenAddr,
		Handler:           o.Middleware(srv.Handler()),
		ReadHeaderTimeout: cfg.Server.ReadHeaderTimeout.Duration,
		MaxHeaderBytes:    cfg.Server.MaxHeaderBytes,
		// No WriteTimeout / ReadTimeout: they would kill long streaming
		// responses (specification section 4). Stall detection is handled
		// by the proxy's ResponseHeaderTimeout.
	}

	// Reload: on SIGHUP build a fresh RuntimeConfig snapshot and swap it
	// in; in-flight requests keep the snapshot they started with
	// (TC-CFG-01/02). The OIDC validator is shared across reloads (JWKS
	// settings changing requires a restart; the spec's reload surface is
	// the mapping/policy/header knobs).
	go func() {
		if err := config.ReloadOnSIGHUP(ctx, *configPath, func(c *config.Config) {
			srv.SetConfig(buildRuntimeConfig(c, validator, logger))
			logger.Info("configuration reloaded")
		}, func(err error) {
			logger.Error("configuration reload failed; keeping previous config", "error", err)
		}); err != nil && !errors.Is(err, context.Canceled) {
			logger.Error("reload watcher stopped", "error", err)
		}
	}()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("companion listening", "addr", cfg.Server.ListenAddr)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	o.SetReady(validator.Ready())
	// Flip the readiness gauge when the JWKS initial load lands (it loads
	// in the background, so poll cheaply until ready or shutdown).
	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if validator.Ready() {
					o.SetReady(true)
					return
				}
			}
		}
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}

	logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return httpServer.Shutdown(shutdownCtx)
}

// buildRuntimeConfig turns a *config.Config into the pipeline's immutable
// runtime snapshot.
func buildRuntimeConfig(c *config.Config, validator *oidc.Validator, logger *slog.Logger) *server.RuntimeConfig {
	policy, err := bodypolicy.New(bodypolicy.Options{
		Enabled:                 c.BodyPolicy.Enabled,
		Mode:                    bodypolicy.Mode(c.BodyPolicy.TagsMode),
		AllowedClientTagsPrefix: c.BodyPolicy.AllowedClientTagsPrefix,
		MaxJSONBodyBytes:        c.BodyPolicy.MaxJSONBodyBytes,
	})
	if err != nil {
		// Cannot happen for validated configs; fail loudly rather than
		// silently disabling the policy.
		panic("companion: invalid body policy: " + err.Error())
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
		}, c.LiteLLM.ServiceAPIKey, logger),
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

// governanceOptions converts the config governance block into the headers
// processor's per-request injection options. The master switch wins: when
// disabled the zero Governance emits nothing, so behavior is identical to a
// configuration without the block. A validated config cannot fail the timeout
// conversion; panic rather than silently dropping a configured header.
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
		panic("companion: invalid governance timeout: " + err.Error())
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

// newLogger builds the process logger from the configured level. Unknown
// levels fall back to info.
func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	switch level {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lvl}))
}
