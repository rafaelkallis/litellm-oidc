// Command companion is the entrypoint for litellm-oidc-companion, the OIDC
// authenticating reverse proxy in front of LiteLLM Proxy.
package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/rafaelkallis/litellm-oidc/internal/config"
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
	logger.Info("litellm-oidc-companion starting",
		"listen_addr", cfg.Server.ListenAddr,
		"litellm_base_url", cfg.LiteLLM.BaseURL,
		"config_path", *configPath,
	)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// TODO: wire the HTTP server, OIDC authenticator, header/body middleware,
	// and streaming reverse proxy. Then run them under ctx and reload config
	// via config.ReloadOnSIGHUP on SIGHUP without dropping active streams.

	<-ctx.Done()
	logger.Info("shutting down")
	return nil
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
