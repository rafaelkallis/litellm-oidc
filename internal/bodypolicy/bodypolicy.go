// Package bodypolicy implements FR-4 (request body handling) for JSON request
// bodies: it guards the body size and rewrites the top-level "tags" field of
// the JSON document according to body_policy.tags_mode.
//
// Non-JSON, binary, multipart, and streaming-upload bodies are never buffered
// or parsed. Callers must consult Applicable before reading anything; when it
// reports false the body is streamed through untouched.
//
// JSON decoding uses encoding/json with UseNumber so that integer literals
// (including values beyond float64 precision and beyond int64) survive the
// transform byte-exactly; unknown keys and key types are preserved.
//
// Error contract:
//
//   - ErrBodyTooLarge: the body exceeds max_json_body_bytes. The proxy (Wave 2)
//     maps this to 413 Payload Too Large.
//   - ErrInvalidJSON: the body is not a single valid JSON document. The
//     recommended default is to pass the body through unmodified rather than
//     reject it, so non-standard but functioning clients are not broken; the
//     pass-through-vs-400 decision belongs to the caller.
package bodypolicy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Mode selects how the top-level "tags" field of a JSON body is transformed.
type Mode string

// Supported tags modes. They mirror body_policy.tags_mode in the YAML schema.
const (
	// ModeIgnore leaves the body untouched (it still flows through the
	// size guard and applicability pipeline).
	ModeIgnore Mode = "ignore"
	// ModeStrip removes the "tags" key entirely.
	ModeStrip Mode = "strip"
	// ModeMergeAllowlisted keeps only client-supplied tags that carry the
	// allowed_client_tags_prefix prefix; all other client tags are dropped.
	// System tags (org:/team:/project:/client:) are not merged here — they
	// reach LiteLLM via the x-litellm-tags header later.
	ModeMergeAllowlisted Mode = "merge_allowlisted"
	// ModeOverwrite replaces "tags" with the resolved system tags supplied
	// to Apply.
	ModeOverwrite Mode = "overwrite"
)

// DefaultPathPrefixes are the applicable path prefixes used when
// Options.ApplicablePathPrefixes is empty.
var DefaultPathPrefixes = []string{
	"/v1/chat/completions",
	"/v1/completions",
	"/v1/responses",
	"/v1/messages",
	"/v1/embeddings",
}

// DefaultMaxJSONBodyBytes is used when Options.MaxJSONBodyBytes is zero;
// it matches the config default (4 MiB).
const DefaultMaxJSONBodyBytes int64 = 4 << 20

// ErrBodyTooLarge is returned when a JSON body exceeds max_json_body_bytes,
// either per its Content-Length header or while reading a chunked body.
var ErrBodyTooLarge = errors.New("bodypolicy: JSON body exceeds max_json_body_bytes")

// ErrInvalidJSON is returned when the body is not a single valid JSON document.
var ErrInvalidJSON = errors.New("bodypolicy: request body is not valid JSON")

// Options configures a Policy. It mirrors the body_policy section of the
// YAML schema (see internal/config).
type Options struct {
	// Enabled mirrors body_policy.enabled. A disabled policy never reports
	// Applicable true and Apply is a no-op.
	Enabled bool
	// Mode mirrors body_policy.tags_mode. Required.
	Mode Mode
	// AllowedClientTagsPrefix mirrors body_policy.allowed_client_tags_prefix.
	// Only used by ModeMergeAllowlisted; when empty, no client tag survives.
	AllowedClientTagsPrefix string
	// MaxJSONBodyBytes mirrors body_policy.max_json_body_bytes. Zero selects
	// DefaultMaxJSONBodyBytes.
	MaxJSONBodyBytes int64
	// ApplicablePathPrefixes selects the request paths the policy applies to.
	// Empty selects DefaultPathPrefixes.
	ApplicablePathPrefixes []string
}

// Policy is an immutable body-transformation engine. It is safe for
// concurrent use.
type Policy struct {
	enabled bool
	mode    Mode
	prefix  string
	max     int64
	paths   []string
}

// New validates Options and returns a Policy.
func New(opts Options) (*Policy, error) {
	switch opts.Mode {
	case ModeIgnore, ModeStrip, ModeMergeAllowlisted, ModeOverwrite:
	default:
		return nil, fmt.Errorf("bodypolicy: invalid tags_mode %q: must be one of %q, %q, %q, %q",
			opts.Mode, ModeIgnore, ModeStrip, ModeMergeAllowlisted, ModeOverwrite)
	}
	max := opts.MaxJSONBodyBytes
	if max <= 0 {
		max = DefaultMaxJSONBodyBytes
	}
	paths := opts.ApplicablePathPrefixes
	if len(paths) == 0 {
		paths = DefaultPathPrefixes
	}
	return &Policy{
		enabled: opts.Enabled,
		mode:    opts.Mode,
		prefix:  opts.AllowedClientTagsPrefix,
		max:     max,
		paths:   paths,
	}, nil
}

// Applicable reports whether the policy should inspect and possibly rewrite
// the request body. It is true only when the policy is enabled, the
// Content-Type starts with "application/json" (parameters such as
// "charset=utf-8" are allowed), and the path starts with one of the
// configured applicable path prefixes.
//
// When Applicable is false the body must be streamed through untouched:
// never buffer or parse it. A nil receiver reports false.
func (p *Policy) Applicable(path, contentType string) bool {
	if p == nil || !p.enabled {
		return false
	}
	ct := strings.TrimSpace(contentType)
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i] // drop parameters such as "; charset=utf-8"
	}
	if !strings.EqualFold(strings.TrimSpace(ct), "application/json") {
		return false
	}
	for _, prefix := range p.paths {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// ReadBody reads and buffers a body already deemed applicable. contentLength
// is the value of the request's Content-Length header, or -1 when absent
// (chunked or otherwise length-less bodies).
//
// The size guard is enforced twice: up front against the advertised
// Content-Length, and while reading via an io.LimitReader so chunked bodies
// cannot exceed max_json_body_bytes either. ReadBody returns ErrBodyTooLarge
// in both cases; the caller maps it to 413.
func (p *Policy) ReadBody(r io.Reader, contentLength int64) ([]byte, error) {
	if contentLength > p.max {
		return nil, fmt.Errorf("%w: Content-Length %d > %d", ErrBodyTooLarge, contentLength, p.max)
	}
	body, err := io.ReadAll(io.LimitReader(r, p.max+1))
	if err != nil {
		return nil, fmt.Errorf("bodypolicy: reading request body: %w", err)
	}
	if int64(len(body)) > p.max {
		return nil, fmt.Errorf("%w: body is at least %d bytes > %d", ErrBodyTooLarge, len(body), p.max)
	}
	return body, nil
}

// Result describes the outcome of Apply.
type Result struct {
	// Body holds the mutated body when Transformed is true. When Transformed
	// is false, Body is nil and the caller must forward the original bytes
	// unchanged.
	Body []byte
	// Transformed reports whether the body was rewritten.
	Transformed bool
	// Length is the exact byte length of Body. When Transformed is true the
	// caller should set Content-Length to Length (Length always matches
	// len(Body)); this is preferred over chunked framing.
	Length int
	// ChunkedRecommended reports that the caller should forward with chunked
	// transfer encoding instead of Content-Length. It is always false today:
	// Apply buffers the whole body and returns the exact length, so
	// Content-Length is always known and preferred.
	ChunkedRecommended bool
}

// Apply transforms the top-level "tags" field of a JSON body according to the
// configured mode. systemTags is the resolved system tag list; it is used
// only by ModeOverwrite.
//
// Behaviour:
//
//   - ignore: the body is returned untouched (Transformed false).
//   - strip: the "tags" key is removed (no-op when absent).
//   - merge_allowlisted: "tags" is replaced with only those client tags that
//     carry the allowed prefix; when the prefix is empty no client tag
//     survives. System tags are not merged here.
//   - overwrite: "tags" is replaced with systemTags (an empty list yields
//     "tags": []; the key is created if absent).
//
// If the body is not a single valid JSON document, Apply returns
// ErrInvalidJSON and no Result; the recommended default is to forward the
// original body unmodified. If the top-level value is not a JSON object, or
// "tags" is not an array of strings, the body is left untouched (Transformed
// false) rather than rejected.
//
// The body is additionally size-guarded inside Apply (defence in depth): a
// buffer exceeding max_json_body_bytes yields ErrBodyTooLarge regardless of
// how the caller obtained it. This applies to every mode, including ignore.
//
// Decoding uses UseNumber and re-encoding disables HTML escaping, so unknown
// keys, nesting, and numeric literals (including integers beyond float64 and
// int64 precision) are preserved exactly; key ordering is not preserved.
func (p *Policy) Apply(body []byte, systemTags []string) (Result, error) {
	if p == nil || !p.enabled {
		return Result{}, nil
	}
	if int64(len(body)) > p.max {
		return Result{}, fmt.Errorf("%w: body is %d bytes > %d", ErrBodyTooLarge, len(body), p.max)
	}
	if p.mode == ModeIgnore {
		return Result{}, nil
	}

	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrInvalidJSON, err)
	}
	if dec.More() {
		return Result{}, fmt.Errorf("%w: trailing data after JSON document", ErrInvalidJSON)
	}

	obj, ok := doc.(map[string]any)
	if !ok {
		// Top-level arrays/scalars carry no "tags" field: pass through.
		return Result{}, nil
	}

	switch p.mode {
	case ModeStrip:
		if _, present := obj["tags"]; !present {
			return Result{}, nil
		}
		delete(obj, "tags")
	case ModeMergeAllowlisted:
		raw, present := obj["tags"]
		if !present {
			return Result{}, nil
		}
		tags, ok := raw.([]any)
		if !ok {
			return Result{}, nil // non-array "tags": conservative pass-through
		}
		kept := make([]any, 0, len(tags))
		for _, t := range tags {
			s, isStr := t.(string)
			if !isStr {
				return Result{}, nil // non-string element: conservative pass-through
			}
			if p.prefix != "" && strings.HasPrefix(s, p.prefix) {
				kept = append(kept, s)
			}
		}
		obj["tags"] = kept
	case ModeOverwrite:
		tags := make([]any, len(systemTags))
		for i, s := range systemTags {
			tags[i] = s
		}
		obj["tags"] = tags
	default:
		return Result{}, fmt.Errorf("bodypolicy: unhandled tags_mode %q", p.mode)
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(obj); err != nil {
		return Result{}, fmt.Errorf("bodypolicy: re-encoding body: %w", err)
	}
	out := bytes.TrimSuffix(buf.Bytes(), []byte("\n")) // Encoder appends a newline
	return Result{Body: out, Transformed: true, Length: len(out)}, nil
}
