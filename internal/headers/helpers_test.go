package headers

import (
	"context"
	"log/slog"
	"strings"
	"sync"
)

// captureLogger is a slog handler that records formatted output so
// tests can assert secrets never reach the logs.
type captureLogger struct {
	mu      sync.Mutex
	entries []string
}

func (c *captureLogger) Enabled(_ context.Context, _ slog.Level) bool { return true }

func (c *captureLogger) Handle(_ context.Context, r slog.Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = append(c.entries, r.Message)
	return nil
}

func (c *captureLogger) WithAttrs([]slog.Attr) slog.Handler { return c }

func (c *captureLogger) WithGroup(string) slog.Handler { return c }

// contains reports whether any captured entry contains substr.
func (c *captureLogger) contains(substr string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.entries {
		if strings.Contains(e, substr) {
			return true
		}
	}
	return false
}
