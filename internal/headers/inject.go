package headers

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
)

// InjectPhase writes the trusted upstream headers into header:
//
//   - Authorization: Bearer <serviceAPIKey> — unconditional overwrite,
//     so a client bearer token (or anything the strip phase missed)
//     can never leak upstream (TC-HDR-02).
//   - The end-user-id header with Identity.UserID (TC-HDR-03).
//   - The spend-logs-metadata header as compact JSON with the fixed
//     key order org_id, team_id, project_id, client_id, auth_sub,
//     email — empty values are included, not omitted (TC-HDR-04),
//     subject to the size guard in metadataJSON.
//   - The tags header: configured TagFormat templates with
//     {org_id}/{team_id}/{project_id}/{client_id} substituted and
//     comma-joined (TC-HDR-05).
//   - Governance headers, only for the options that are configured
//     (TC-HDR-07).
//
// Trace handling is intentionally NOT part of this phase; use
// ResolveTraceID and set the trace header from its return value so the
// caller can echo the same id in the response (TC-HDR-06).
//
// The service API key is never logged and never appears in returned
// errors.
func (p *Processor) InjectPhase(header http.Header, identity Identity) {
	// Service auth: overwrite, never append.
	header.Set("Authorization", "Bearer "+p.serviceAPIKey)

	header.Set(p.opts.EndUserIDHeader, identity.UserID)

	header.Set(p.opts.MetadataHeader, p.metadataJSON(identity))

	header.Set(p.opts.TagsHeader, p.tags(identity))

	g := p.opts.Governance
	if g.EnableMessageRedaction != nil {
		header.Set(p.opts.EnableMessageRedactionHeader, strconv.FormatBool(*g.EnableMessageRedaction))
	}
	if g.Timeout != "" {
		header.Set(p.opts.TimeoutHeader, g.Timeout)
	}
	if g.NumRetries != nil {
		header.Set(p.opts.NumRetriesHeader, strconv.Itoa(*g.NumRetries))
	}
}

// metadataField is one ordered key/value pair of the spend-logs
// metadata payload.
type metadataField struct {
	Key   string
	Value string
}

// metadataJSON builds the compact spend-logs metadata payload with keys
// in the fixed order org_id, team_id, project_id, client_id, auth_sub,
// email. Empty values are included as empty strings (the spec example
// shows all keys present).
//
// Size guard: if the full payload exceeds ~1900 bytes (keeping the
// header comfortably under the 2 KB limit), fields are dropped and the
// payload re-encoded until it fits. Drop order: email first, then
// auth_sub, then team_id. org_id is always kept. Dropping is logged
// (via the processor logger, if any) with the dropped key name only —
// never the dropped value, and never the service API key.
func (p *Processor) metadataJSON(id Identity) string {
	fields := []metadataField{
		{"org_id", id.OrgID},
		{"team_id", id.TeamID},
		{"project_id", id.ProjectID},
		{"client_id", id.ClientID},
		{"auth_sub", id.AuthSub},
		{"email", id.Email},
	}
	// Drop order when over the guard: email first, then auth_sub, then
	// team_id. org_id, project_id and client_id always stay.
	dropOrder := []string{"email", "auth_sub", "team_id"}

	payload := encodeMetadata(fields)
	if len(payload) <= defaultMetadataMaxBytes {
		return payload
	}
	for _, key := range dropOrder {
		fields = removeFirst(fields, key)
		payload = encodeMetadata(fields)
		if len(payload) <= defaultMetadataMaxBytes {
			if p.logger != nil {
				p.logger.Warn("headers: spend-logs metadata over size guard, dropped fields",
					"dropped_key", key,
					"size_bytes", len(payload),
					"limit_bytes", defaultMetadataMaxBytes)
			}
			return payload
		}
	}
	// Only org_id, project_id and client_id remain; values are
	// identity-scoped so this is practically unreachable. Emit as-is
	// rather than truncating identity values.
	if p.logger != nil {
		p.logger.Warn("headers: spend-logs metadata still over size guard after drops",
			"size_bytes", len(payload))
	}
	return payload
}

// encodeMetadata renders fields as compact JSON, preserving order and
// including empty-string values.
func encodeMetadata(fields []metadataField) string {
	var b strings.Builder
	b.WriteByte('{')
	for i, f := range fields {
		if i > 0 {
			b.WriteByte(',')
		}
		keyJSON, _ := json.Marshal(f.Key)
		valJSON, _ := json.Marshal(f.Value)
		b.Write(keyJSON)
		b.WriteByte(':')
		b.Write(valJSON)
	}
	b.WriteByte('}')
	return b.String()
}

// removeFirst returns fields with the first entry whose key matches key
// removed. Order of the remaining entries is preserved.
func removeFirst(fields []metadataField, key string) []metadataField {
	for i, f := range fields {
		if f.Key == key {
			out := make([]metadataField, 0, len(fields)-1)
			out = append(out, fields[:i]...)
			out = append(out, fields[i+1:]...)
			return out
		}
	}
	return fields
}

// tags renders the configured tag templates: each template's
// {org_id}/{team_id}/{project_id}/{client_id} placeholders are replaced
// with the identity values and the results are comma-joined in the
// configured order (TC-HDR-05).
func (p *Processor) tags(id Identity) string {
	replacements := strings.NewReplacer(
		"{org_id}", id.OrgID,
		"{team_id}", id.TeamID,
		"{project_id}", id.ProjectID,
		"{client_id}", id.ClientID,
	)
	tags := make([]string, 0, len(p.opts.TagFormat))
	for _, template := range p.opts.TagFormat {
		tags = append(tags, replacements.Replace(template))
	}
	return strings.Join(tags, ",")
}

// ResolveTraceID determines the trace id for a request per FR-3:
//
//  1. x-trace-id, if present and valid;
//  2. x-request-id, if present and valid;
//  3. traceparent, if present — the 32-hex W3C trace-id portion is
//     extracted and must be non-zero and sane-length;
//  4. otherwise a UUIDv4 is generated from crypto/rand.
//
// Validity is loose by design: non-empty, at most 128 bytes, and no
// characters that would break the header (no CR/LF/space/comma).
// The returned id is what the caller sets on the upstream trace header
// and echoes in the response via ResponsePhase.
func (p *Processor) ResolveTraceID(header http.Header) string {
	for _, name := range []string{"X-Trace-Id", "X-Request-Id"} {
		if v := header.Get(name); validTraceID(v) {
			return v
		}
	}
	if tp := header.Get("Traceparent"); tp != "" {
		if traceID := parseTraceparent(tp); validTraceID(traceID) {
			return traceID
		}
	}
	id := newUUIDv4()
	if p.logger != nil {
		p.logger.Debug("headers: generated trace id", "trace_id", id)
	}
	return id
}

// parseTraceparent extracts the 32-hex trace-id portion of a W3C
// Traceparent header value ("00-<32 hex>-<16 hex>-<2 hex>"). It returns
// "" for anything malformed, including the forbidden versions fe and ff
// (W3C: version ff is invalid). Only the trace-id segment is extracted;
// the span id and flags are deliberately ignored.
func parseTraceparent(value string) string {
	parts := strings.Split(strings.TrimSpace(value), "-")
	if len(parts) != 4 {
		return ""
	}
	version := parts[0]
	if version == "fe" || version == "ff" {
		return ""
	}
	traceID := parts[1]
	if len(traceID) != 32 {
		return ""
	}
	for _, c := range traceID {
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return ""
		}
	}
	// All-zero trace ids are invalid per the W3C spec.
	if strings.Trim(traceID, "0") == "" {
		return ""
	}
	return traceID
}

// validTraceID applies the loose sanity check used for incoming ids.
func validTraceID(v string) bool {
	if v == "" || len(v) > defaultMaxTraceIDLen {
		return false
	}
	for _, c := range v {
		if c == '\r' || c == '\n' || c == ' ' || c == ',' {
			return false
		}
	}
	return true
}

// ResponsePhase sets the resolved trace id on the response headers so
// callers can correlate their request end-to-end (TC-HDR-06).
func (p *Processor) ResponsePhase(respHeader http.Header, traceID string) {
	respHeader.Set(p.opts.TraceIDHeader, traceID)
}
