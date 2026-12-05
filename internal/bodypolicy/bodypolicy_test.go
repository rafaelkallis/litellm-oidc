package bodypolicy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

func mustNew(t *testing.T, opts Options) *Policy {
	t.Helper()
	p, err := New(opts)
	if err != nil {
		t.Fatalf("New(%+v): unexpected error: %v", opts, err)
	}
	return p
}

// applyFor builds an applicable policy (enabled) and runs ReadBody+Apply on
// the given body, simulating how the proxy would use the package.
func applyFor(t *testing.T, opts Options, contentType, path, body string, contentLength int64, systemTags []string) (Result, error) {
	t.Helper()
	p := mustNew(t, opts)
	if !p.Applicable(path, contentType) {
		t.Fatalf("expected Applicable(%q, %q) = true", path, contentType)
	}
	raw, err := p.ReadBody(strings.NewReader(body), contentLength)
	if err != nil {
		return Result{}, err
	}
	return p.Apply(raw, systemTags)
}

func decodeTags(t *testing.T, body []byte) []string {
	t.Helper()
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("re-decoding transformed body %s: %v", body, err)
	}
	if dec.More() {
		t.Fatalf("trailing data after JSON document in %s", body)
	}
	tags := []string{}
	if raw, ok := doc["tags"]; ok && raw != nil {
		arr, ok := raw.([]any)
		if !ok {
			t.Fatalf("tags is not an array: %v", raw)
		}
		for _, e := range arr {
			s, ok := e.(string)
			if !ok {
				t.Fatalf("tags element is not a string: %v", e)
			}
			tags = append(tags, s)
		}
	}
	return tags
}

// TC-BODY-01: strip removes "tags", body stays valid JSON, other keys intact.
func TestStripModeRemovesTags(t *testing.T) {
	body := `{"model":"gpt-4o","tags":["user-tag"],"messages":[]}`
	res, err := applyFor(t,
		Options{Enabled: true, Mode: ModeStrip},
		"application/json", "/v1/chat/completions", body, int64(len(body)), nil)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !res.Transformed {
		t.Fatal("expected body to be transformed")
	}
	if res.Length != len(res.Body) {
		t.Fatalf("Length %d != len(Body) %d", res.Length, len(res.Body))
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(res.Body, &doc); err != nil {
		t.Fatalf("transformed body is not valid JSON: %v (%s)", err, res.Body)
	}
	if _, present := doc["tags"]; present {
		t.Fatalf("tags key still present: %s", res.Body)
	}
	if string(doc["model"]) != `"gpt-4o"` || string(doc["messages"]) != `[]` {
		t.Fatalf("other keys not preserved: %s", res.Body)
	}
	// Absent tags key is a no-op.
	res, err = applyFor(t,
		Options{Enabled: true, Mode: ModeStrip},
		"application/json", "/v1/chat/completions", `{"model":"gpt-4o"}`, 17, nil)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if res.Transformed {
		t.Fatalf("expected no-op for absent tags, got %s", res.Body)
	}
}

// TC-BODY-02: merge_allowlisted keeps prefix-matching client tags only.
func TestMergeAllowlistedKeepsPrefixedTags(t *testing.T) {
	body := `{"model":"gpt-4o","tags":["custom:exp1","disallowed","custom:exp2"]}`
	res, err := applyFor(t,
		Options{Enabled: true, Mode: ModeMergeAllowlisted, AllowedClientTagsPrefix: "custom:"},
		"application/json", "/v1/chat/completions", body, int64(len(body)), nil)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	got := decodeTags(t, res.Body)
	want := []string{"custom:exp1", "custom:exp2"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("tags = %v, want %v (body %s)", got, want, res.Body)
	}
	// Empty prefix keeps none of the client tags.
	res, err = applyFor(t,
		Options{Enabled: true, Mode: ModeMergeAllowlisted},
		"application/json", "/v1/chat/completions", body, int64(len(body)), nil)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if got := decodeTags(t, res.Body); len(got) != 0 {
		t.Fatalf("empty prefix should drop all client tags, got %v", got)
	}
}

// TC-BODY-03: overwrite replaces the client tag list with system tags.
func TestOverwriteReplacesWithSystemTags(t *testing.T) {
	body := `{"model":"gpt-4o","tags":["old"],"user":"u1"}`
	res, err := applyFor(t,
		Options{Enabled: true, Mode: ModeOverwrite},
		"application/json", "/v1/chat/completions", body, int64(len(body)),
		[]string{"org:acme", "team:platform"})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	got := decodeTags(t, res.Body)
	want := []string{"org:acme", "team:platform"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("tags = %v, want %v (body %s)", got, want, res.Body)
	}
	if !strings.Contains(string(res.Body), `"user":"u1"`) {
		t.Fatalf("other keys not preserved: %s", res.Body)
	}
	// Absent tags key is created.
	res, err = applyFor(t,
		Options{Enabled: true, Mode: ModeOverwrite},
		"application/json", "/v1/chat/completions", `{"model":"gpt-4o"}`, 17,
		[]string{"org:acme"})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if got := decodeTags(t, res.Body); len(got) != 1 || got[0] != "org:acme" {
		t.Fatalf("overwrite on absent key should create tags, got %v", got)
	}
	// Empty system tags yield "tags": [].
	res, err = applyFor(t,
		Options{Enabled: true, Mode: ModeOverwrite},
		"application/json", "/v1/chat/completions", `{"tags":["old"]}`, 15, nil)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if got := decodeTags(t, res.Body); len(got) != 0 {
		t.Fatalf("empty system tags should yield empty array, got %v", got)
	}
}

// TC-BODY-04: ignore leaves the body byte-identical.
func TestIgnoreLeavesBodyByteIdentical(t *testing.T) {
	// Whitespace and key order are preserved verbatim: ignore must not
	// re-encode at all.
	body := `{ "b" : 1 , "tags" : [ "keep-me" ] , "a" : null }`
	res, err := applyFor(t,
		Options{Enabled: true, Mode: ModeIgnore},
		"application/json", "/v1/chat/completions", body, int64(len(body)), nil)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if res.Transformed {
		t.Fatalf("ignore must not transform, got %s", res.Body)
	}
	if res.Body != nil || res.Length != 0 {
		t.Fatalf("ignore must return nil Body, got %q (len %d)", res.Body, res.Length)
	}
}

// TC-BODY-05: Content-Length accuracy — recompute and re-decode.
func TestContentLengthAccuracy(t *testing.T) {
	cases := []struct {
		name       string
		mode       Mode
		prefix     string
		body       string
		systemTags []string
	}{
		{"strip", ModeStrip, "", `{"model":"gpt-4o","tags":["a","b"],"messages":[{"role":"user","content":"hi"}]}`, nil},
		{"merge", ModeMergeAllowlisted, "custom:", `{"model":"gpt-4o","tags":["custom:x","y","custom:zzz"]}`, nil},
		{"overwrite", ModeOverwrite, "", `{"tags":["old"],"model":"gpt-4o"}`, []string{"org:acme", "team:platform", "project:core"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := applyFor(t,
				Options{Enabled: true, Mode: tc.mode, AllowedClientTagsPrefix: tc.prefix},
				"application/json", "/v1/chat/completions", tc.body, int64(len(tc.body)), tc.systemTags)
			if err != nil {
				t.Fatalf("Apply: %v", err)
			}
			if !res.Transformed {
				t.Fatal("expected transform")
			}
			if res.Length != len(res.Body) {
				t.Fatalf("Length %d != len(Body) %d", res.Length, len(res.Body))
			}
			if int64(len(res.Body)) == int64(len(tc.body)) {
				t.Skip("mutation did not change byte length for this fixture")
			}
			// The exact byte count must match the payload with no
			// truncation or trailing garbage: decode the first res.Length
			// bytes as JSON and verify nothing follows.
			r := bytes.NewReader(res.Body[:res.Length])
			dec := json.NewDecoder(r)
			var doc map[string]any
			dec.UseNumber()
			if err := dec.Decode(&doc); err != nil {
				t.Fatalf("exact-length body is not valid JSON: %v (%q)", err, res.Body[:res.Length])
			}
			if dec.More() {
				t.Fatal("trailing data after the JSON document")
			}
			if _, err := io.ReadAll(dec.Buffered()); err != nil {
				t.Fatalf("buffered remainder: %v", err)
			}
			if remaining := r.Len(); remaining != 0 {
				t.Fatalf("%d trailing bytes after JSON document", remaining)
			}
			decodeTags(t, res.Body) // tags well-formed
		})
	}
}

// TC-BODY-07: oversized bodies are rejected both via Content-Length and while
// reading a chunked (length-less) body.
func TestOversizedBodyRejected(t *testing.T) {
	p := mustNew(t, Options{Enabled: true, Mode: ModeStrip, MaxJSONBodyBytes: 64})
	if !p.Applicable("/v1/chat/completions", "application/json") {
		t.Fatal("expected applicable")
	}

	// Advertised Content-Length over the limit: rejected before reading.
	err := func() error {
		_, err := p.ReadBody(strings.NewReader(strings.Repeat("x", 100)), 100)
		return err
	}()
	if !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("Content-Length case: want ErrBodyTooLarge, got %v", err)
	}

	// Chunked body without Content-Length (-1) growing past the limit while
	// reading: LimitReader(+1) catches it.
	big := strings.Repeat("x", 200)
	_, err = p.ReadBody(strings.NewReader(big), -1)
	if !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("chunked case: want ErrBodyTooLarge, got %v", err)
	}

	// Exactly at the limit is allowed.
	atLimit := strings.Repeat("x", 64)
	raw, err := p.ReadBody(strings.NewReader(atLimit), -1)
	if err != nil {
		t.Fatalf("at-limit body: unexpected error %v", err)
	}
	if len(raw) != 64 {
		t.Fatalf("at-limit body truncated to %d bytes", len(raw))
	}

	// And Apply on an oversized buffer (defence in depth) still errors.
	_, err = p.Apply([]byte(strings.Repeat("x", 100)), nil)
	if !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("Apply oversize: want ErrBodyTooLarge, got %v", err)
	}
}

// Nested-claim preservation: UseNumber must round-trip large integers and
// float-looking literals without float mangling.
func TestNestedClaimsPreservedWithUseNumber(t *testing.T) {
	bigInt := "12345678901234567890" // > uint64
	largeInt64 := "9223372036854775807"
	float := "1.500"
	body := `{"model":"gpt-4o","tags":["old"],"metadata":{"big":` + bigInt +
		`,"max":` + largeInt64 + `,"price":` + float + `},"nested":{"deep":{"arr":[` + bigInt + `,true,null]}}}`
	res, err := applyFor(t,
		Options{Enabled: true, Mode: ModeStrip},
		"application/json", "/v1/chat/completions", body, int64(len(body)), nil)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	for _, lit := range []string{bigInt, largeInt64, float} {
		if !strings.Contains(string(res.Body), lit) {
			t.Fatalf("literal %s mangled in %s", lit, res.Body)
		}
	}
	// Semantic round-trip through UseNumber decoding.
	dec := json.NewDecoder(bytes.NewReader(res.Body))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("re-decode: %v", err)
	}
	meta := doc["metadata"].(map[string]any)
	if meta["big"].(json.Number).String() != bigInt {
		t.Fatalf("big int not preserved: %v", meta["big"])
	}
	if meta["max"].(json.Number).String() != largeInt64 {
		t.Fatalf("int64 max not preserved: %v", meta["max"])
	}
	if meta["price"].(json.Number).String() != float {
		t.Fatalf("float literal not preserved: %v", meta["price"])
	}
	deep := doc["nested"].(map[string]any)["deep"].(map[string]any)["arr"].([]any)
	if deep[0].(json.Number).String() != bigInt || deep[1] != true || deep[2] != nil {
		t.Fatalf("nested array not preserved: %v", deep)
	}
}

// Invalid JSON surfaces ErrInvalidJSON; the default recommendation is to pass
// the original body through unmodified (Wave 2 owns the decision).
func TestInvalidJSON(t *testing.T) {
	p := mustNew(t, Options{Enabled: true, Mode: ModeStrip})
	for _, body := range []string{`{"tags":`, `not json at all`, `{"a":1}{"b":2}`, ``} {
		_, err := p.Apply([]byte(body), nil)
		if !errors.Is(err, ErrInvalidJSON) {
			t.Fatalf("Apply(%q): want ErrInvalidJSON, got %v", body, err)
		}
	}
}

// Non-JSON content types (multipart, binary, SSE-style uploads) are never
// applicable, regardless of path or config.
func TestNonJSONContentTypeNotApplicable(t *testing.T) {
	p := mustNew(t, Options{Enabled: true, Mode: ModeStrip})
	for _, ct := range []string{
		"multipart/form-data; boundary=xyz",
		"audio/mpeg",
		"image/png",
		"application/octet-stream",
		"text/plain",
		"",
	} {
		if p.Applicable("/v1/audio/transcriptions", ct) {
			t.Fatalf("content type %q must not be applicable", ct)
		}
		if p.Applicable("/v1/files", ct) {
			t.Fatalf("content type %q must not be applicable on /v1/files", ct)
		}
	}
	// JSON with parameters still applies.
	if !p.Applicable("/v1/chat/completions", "application/json; charset=utf-8") {
		t.Fatal("application/json with parameters must be applicable")
	}
	if !p.Applicable("/v1/embeddings", "APPLICATION/JSON") {
		t.Fatal("content-type match must be case-insensitive")
	}
}

// Non-applicable paths never trip the policy even with a JSON content type;
// custom prefix lists replace the defaults.
func TestPathPrefixes(t *testing.T) {
	p := mustNew(t, Options{Enabled: true, Mode: ModeStrip})
	for _, path := range []string{"/v1/audio/transcriptions", "/v1/files", "/key/generate", "/v1/chat/completions/extra/deep"} {
		// The last one must match (prefix semantics); the others must not.
		want := path == "/v1/chat/completions/extra/deep"
		if got := p.Applicable(path, "application/json"); got != want {
			t.Fatalf("Applicable(%q) = %v, want %v", path, got, want)
		}
	}
	custom := mustNew(t, Options{Enabled: true, Mode: ModeStrip, ApplicablePathPrefixes: []string{"/v1/audio"}})
	if !custom.Applicable("/v1/audio/transcriptions", "application/json") {
		t.Fatal("custom prefix must apply")
	}
	if custom.Applicable("/v1/chat/completions", "application/json") {
		t.Fatal("default prefixes must not apply when a custom list is given")
	}
}

// Disabled policy (and zero-value policy) is a full pass-through.
func TestDisabledPolicyPassThrough(t *testing.T) {
	disabled := mustNew(t, Options{Enabled: false, Mode: ModeStrip})
	if disabled.Applicable("/v1/chat/completions", "application/json") {
		t.Fatal("disabled policy must not be applicable")
	}
	res, err := disabled.Apply([]byte(`{"tags":["x"]}`), nil)
	if err != nil {
		t.Fatalf("Apply on disabled policy: %v", err)
	}
	if res.Transformed || res.Body != nil || res.Length != 0 {
		t.Fatalf("disabled Apply must be a no-op, got %+v", res)
	}
	var nilPolicy *Policy
	if nilPolicy.Applicable("/v1/chat/completions", "application/json") {
		t.Fatal("nil policy must not be applicable")
	}
	res, err = nilPolicy.Apply([]byte(`{"tags":["x"]}`), nil)
	if err != nil {
		t.Fatalf("Apply on nil policy: %v", err)
	}
	if res.Transformed {
		t.Fatalf("nil Apply must be a no-op, got %+v", res)
	}
}

// Conservative pass-through: non-array or non-string-element "tags" and
// non-object top-level documents are forwarded untouched rather than rejected.
func TestConservativePassThrough(t *testing.T) {
	p := mustNew(t, Options{Enabled: true, Mode: ModeMergeAllowlisted, AllowedClientTagsPrefix: "custom:"})
	cases := []string{
		`{"tags":"not-an-array"}`,
		`{"tags":[1,2,3]}`,
		`{"tags":null}`,
		`[1,2,3]`,
		`"scalar"`,
		`42`,
		`null`,
	}
	for _, body := range cases {
		res, err := p.Apply([]byte(body), nil)
		if err != nil {
			t.Fatalf("Apply(%q): unexpected error %v", body, err)
		}
		if res.Transformed {
			t.Fatalf("Apply(%q): expected pass-through, got %s", body, res.Body)
		}
	}
}

// New rejects invalid modes.
func TestNewRejectsInvalidMode(t *testing.T) {
	if _, err := New(Options{Enabled: true, Mode: "bogus"}); err == nil {
		t.Fatal("expected error for invalid mode")
	}
	if _, err := New(Options{Enabled: true, Mode: ""}); err == nil {
		t.Fatal("expected error for empty mode")
	}
}

// HTML-escaping must be off so bodies containing <, >, & survive unchanged.
func TestNoHTMLEscaping(t *testing.T) {
	res, err := applyFor(t,
		Options{Enabled: true, Mode: ModeOverwrite},
		"application/json", "/v1/chat/completions", `{"tags":["old"],"prompt":"a < b & c"}`, 33,
		[]string{"org:<acme>"})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	// With HTML escaping enabled Go would emit <, >, &; assert those
	// escape sequences are absent.
	for _, esc := range []string{"\\u003c", "\\u003e", "\\u0026"} {
		if strings.Contains(string(res.Body), esc) {
			t.Fatalf("HTML escaping must be disabled, found %s: %s", esc, res.Body)
		}
	}
	if !strings.Contains(string(res.Body), `"org:<acme>"`) || !strings.Contains(string(res.Body), `a < b & c`) {
		t.Fatalf("raw characters not preserved: %s", res.Body)
	}
}
