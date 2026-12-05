package testutil

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
)

// LogCapture is a thread-safe io.Writer that captures the companion's
// structured JSON logs. Point the service's slog handler at it in tests
// (slog.NewJSONHandler(cap, nil)) and then use Entries / Entry Fields to
// assert on what was logged — including proving that secrets (raw JWTs,
// API keys, prompt text) do NOT appear.
type LogCapture struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

// NewLogCapture returns an empty capture. Convenience constructor for
// handler wiring.
func NewLogCapture() *LogCapture { return &LogCapture{} }

// Write implements io.Writer.
func (c *LogCapture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.Write(p)
}

// String returns everything captured so far, one JSON object per line.
func (c *LogCapture) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

// Reset clears the capture.
func (c *LogCapture) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.buf.Reset()
}

// LogEntry is one decoded JSON log line. Any field not present in the line
// is absent from the map.
type LogEntry map[string]any

// Entries decodes every non-empty line captured so far into a LogEntry.
// Malformed lines yield an error naming the offending line.
func (c *LogCapture) Entries() ([]LogEntry, error) {
	return ParseLogEntries(strings.NewReader(c.String()))
}

// MustEntries is Entries but fails the test on malformed lines.
func (c *LogCapture) MustEntries(t *testing.T) []LogEntry {
	t.Helper()
	entries, err := c.Entries()
	if err != nil {
		t.Fatalf("testutil: captured log is not valid JSON-lines: %v", err)
	}
	return entries
}

// ParseLogEntries decodes newline-delimited JSON objects from r.
func ParseLogEntries(r io.Reader) ([]LogEntry, error) {
	var entries []LogEntry
	dec := json.NewDecoder(r)
	for {
		var e LogEntry
		if err := dec.Decode(&e); err != nil {
			if err == io.EOF {
				break
			}
			return entries, fmt.Errorf("testutil: decode log entry: %w", err)
		}
		entries = append(entries, e)
	}
	return entries, nil
}

// Find returns the first entry whose field `field` equals `value`.
func Find(entries []LogEntry, field string, value any) (LogEntry, bool) {
	for _, e := range entries {
		if v, ok := e[field]; ok && v == value {
			return e, true
		}
	}
	return nil, false
}

// MustFind is Find but fails the test when no entry matches.
func MustFind(t *testing.T, entries []LogEntry, field string, value any) LogEntry {
	t.Helper()
	e, ok := Find(entries, field, value)
	if !ok {
		t.Fatalf("testutil: no log entry with %s = %v among %d entries", field, value, len(entries))
	}
	return e
}

// HasField reports whether the entry contains the named field (slog emits
// the level under "level", message under "msg").
func (e LogEntry) HasField(field string) bool {
	_, ok := e[field]
	return ok
}

// Field returns the entry's value for field and whether it exists.
func (e LogEntry) Field(field string) (any, bool) {
	v, ok := e[field]
	return v, ok
}

// ContainsSensitive reports whether any captured text contains the given
// secret — the helper behind TC-OBS-01's "does not contain raw JWT, service
// API key, or prompt text" assertion.
func (c *LogCapture) ContainsSensitive(secret string) bool {
	return strings.Contains(c.String(), secret)
}

// MustNotContainSensitive fails the test if any of the secrets appear in
// the captured logs. Each check is reported individually so a failure says
// which secret leaked.
func (c *LogCapture) MustNotContainSensitive(t *testing.T, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if s == "" {
			continue
		}
		if c.ContainsSensitive(s) {
			t.Fatalf("testutil: log output contains sensitive value %q", redact(s))
		}
	}
}

func redact(s string) string {
	if len(s) <= 8 {
		return "***"
	}
	return s[:4] + "..." + s[len(s)-4:]
}

// NewJSONHandler returns a slog.Handler writing JSON logs to the capture,
// ready to be installed as the service's logger in tests
// (slog.New(cap.NewJSONHandler(slog.LevelDebug))).
func (c *LogCapture) NewJSONHandler(level slog.Level) slog.Handler {
	return slog.NewJSONHandler(c, &slog.HandlerOptions{Level: level})
}

// Discard is an slog.Handler writing nowhere, handy as a default when a
// test does not want log assertions.
func Discard() slog.Handler {
	return slog.NewJSONHandler(io.Discard, nil)
}

// CaptureGlobal redirects the default slog logger at the capture and
// returns a restore func. Use only when the service under test logs via the
// package-default slog.Default().
func (c *LogCapture) CaptureGlobal(level slog.Level) (restore func()) {
	prev := slog.Default()
	slog.SetDefault(slog.New(c.NewJSONHandler(level)))
	return func() { slog.SetDefault(prev) }
}
