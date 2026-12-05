package obs

import (
	"log/slog"
	"time"
)

// AccessEntry is one request's audit record. It is deliberately a closed
// set of typed fields — it has no place for Authorization headers, tokens,
// API keys, or bodies, and Log serializes exactly these fields and nothing
// else (spec FR-6 / section 4: never log bearer tokens, API keys, or
// sensitive payloads).
type AccessEntry struct {
	TraceID        string
	UserID         string
	OrgID          string
	TeamID         string
	ProjectID      string
	ClientID       string
	Method         string
	Path           string
	UpstreamStatus int
	Latency        time.Duration
	Error          string
}

// AccessLogger emits one structured JSON line per request via slog. Every
// field is a plain string/int/duration — slog's JSON handler would happily
// serialize a nested struct, but AccessEntry cannot carry one, so there is
// no way to smuggle a header map or body into the log line.
type AccessLogger struct {
	logger *slog.Logger
}

// NewAccessLogger returns an AccessLogger writing to logger. A nil logger
// falls back to slog.Default().
func NewAccessLogger(logger *slog.Logger) *AccessLogger {
	if logger == nil {
		logger = slog.Default()
	}
	return &AccessLogger{logger: logger}
}

// Log emits exactly one JSON log line for entry, with snake_case keys:
// trace_id, user_id, org_id, team_id, project_id, client_id, method, path,
// status, latency_ms, error. Absent identity fields are still emitted as
// empty strings so the log schema is stable for downstream consumers.
func (a *AccessLogger) Log(entry AccessEntry) {
	a.logger.Info("access",
		"trace_id", entry.TraceID,
		"user_id", entry.UserID,
		"org_id", entry.OrgID,
		"team_id", entry.TeamID,
		"project_id", entry.ProjectID,
		"client_id", entry.ClientID,
		"method", entry.Method,
		"path", entry.Path,
		"status", entry.UpstreamStatus,
		"latency_ms", float64(entry.Latency.Nanoseconds())/1e6,
		"error", entry.Error,
	)
}
