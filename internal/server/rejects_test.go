package server_test

// HTTP-pipeline authentication rejection coverage that complements the unit
// tests in the oidc package: every case here drives a real request through the
// full harness (config.Load -> oidc validator -> server pipeline -> mock
// LiteLLM) and asserts both the client-visible response and that the mock
// upstream was never contacted.
//
// Covers tests.md TC-AUTH-02..08 at the HTTP layer and TC-AUTH-03's
// scheme/empty-token variants.

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rafaelkallis/litellm-oidc/internal/testutil"
)

// doRawRequest issues a request against the harness server with exactly the
// supplied headers, returning the client-side response. Unlike
// harness.authedRequest it does not mint or attach a token, so tests can
// control the Authorization header (or omit it) precisely.
func doRawRequest(t *testing.T, h *harness, method, path string, body io.Reader, headers map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, h.srv.URL+path, body)
	if err != nil {
		t.Fatalf("build request %s %s: %v", method, path, err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := h.srv.Client().Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	return resp
}

// assertResponseStatus drains resp's body and asserts the status code,
// returning the body bytes for optional further assertions. Callers close the
// body with a defer at the call site so bodyclose sees an explicit close.
func assertResponseStatus(t *testing.T, resp *http.Response, want int) []byte {
	t.Helper()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	if resp.StatusCode != want {
		t.Fatalf("status = %d, want %d (body %q)", resp.StatusCode, want, body)
	}
	return body
}

// assertAuthRejected asserts the FR-1 rejection contract shared by
// TC-AUTH-02..08: 401, a Bearer WWW-Authenticate challenge, and no upstream
// request.
func assertAuthRejected(t *testing.T, resp *http.Response, upstream *testutil.MockLiteLLM) {
	t.Helper()
	assertResponseStatus(t, resp, http.StatusUnauthorized)
	if got := resp.Header.Get("WWW-Authenticate"); !strings.HasPrefix(got, "Bearer") {
		t.Errorf("WWW-Authenticate = %q, want a Bearer challenge", got)
	}
	if n := upstream.RecordedCount(); n != 0 {
		t.Errorf("upstream received %d requests, want 0 (auth must reject before proxying)", n)
	}
}

// TC-AUTH-03: a non-Bearer scheme and a Bearer header with no usable token
// are rejected server-side before the upstream is contacted. bearerToken
// (server.go) maps "Basic ..." to errBadScheme; "Bearer" is shorter than the
// "Bearer " prefix so it is errBadScheme too, and a trailing-space-only value
// is trimmed to "Bearer" by net/http before reaching the handler, so it takes
// the same path. "Bearer not-a-jwt" reaches the validator as ErrMalformed.
func TestTCAuth03MalformedAuthorizationScheme(t *testing.T) {
	h := newHarness(t, nil)
	h.waitReady()

	cases := []struct {
		name string
		auth string
	}{
		{"basic_scheme", "Basic dXNlcjpwYXNz"},
		{"bearer_without_token", "Bearer"},
		{"bearer_empty_token", "Bearer   "},
		{"bearer_not_a_jwt", "Bearer not-a-jwt"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h.litellm.Reset()
			resp := doRawRequest(t, h, http.MethodPost, "/v1/chat/completions",
				strings.NewReader(`{"model":"gpt-4o","messages":[]}`),
				map[string]string{"Authorization": tc.auth, "Content-Type": "application/json"})
			defer resp.Body.Close()
			assertAuthRejected(t, resp, h.litellm)
		})
	}
}

// TC-AUTH-02..08 at the HTTP layer: each authentication failure mode returns
// 401 with a Bearer challenge and never reaches the upstream. Tokens are
// minted with the mock issuer's trusted key except for the invalid-signature
// case, which uses a fresh unrelated key so rejection is attributable to the
// signature rather than the claims.
func TestTCAuth02To08HTTPRejections(t *testing.T) {
	h := newHarness(t, nil)
	h.waitReady()

	trusted, err := h.oidcMock.SigningKey("")
	if err != nil {
		t.Fatalf("mock signing key: %v", err)
	}
	valid := testutil.TokenOptions{
		Key:      trusted,
		Issuer:   h.oidcMock.URL(),
		Audience: []string{testAud},
		Subject:  testSub,
	}

	cases := []struct {
		name string
		auth string // "" means no Authorization header at all
	}{
		{"missing_header", ""},
		{"malformed_token", "Bearer not-a-jwt"},
		{"invalid_signature", "Bearer " + testutil.MustMintWrongKeyToken(testutil.TokenOptions{
			Issuer:   h.oidcMock.URL(),
			Audience: []string{testAud},
			Subject:  testSub,
		})},
		{"expired", "Bearer " + testutil.MustMintExpiredToken(valid)},
		{"not_yet_valid", "Bearer " + testutil.MustMintNotYetValidToken(valid)},
		{"issuer_mismatch", "Bearer " + testutil.MustMintWrongIssuerToken(valid, h.oidcMock.URL())},
		{"audience_mismatch", "Bearer " + testutil.MustMintWrongAudienceToken(valid, testAud)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h.litellm.Reset()
			headers := map[string]string{"Content-Type": "application/json"}
			if tc.auth != "" {
				headers["Authorization"] = tc.auth
			}
			resp := doRawRequest(t, h, http.MethodPost, "/v1/chat/completions",
				strings.NewReader(`{"model":"gpt-4o","messages":[]}`), headers)
			defer resp.Body.Close()
			assertAuthRejected(t, resp, h.litellm)
		})
	}
}

// TC-MAP-08: with missing_project_policy "reject", a request without an
// x-project-id header is rejected 400 (mapping.ErrProjectMissing is mapped to
// StatusBadRequest in server.mappingError) before the upstream is contacted.
// A positive control with an explicit project header proves the policy only
// fires when the project is actually missing.
func TestTCMap08MissingProjectRejectPolicy(t *testing.T) {
	h := newHarness(t, func(y string) string {
		return strings.Replace(y,
			`missing_project_policy: "default"`,
			`missing_project_policy: "reject"`, 1)
	})
	h.waitReady()

	resp, err := h.authedRequest(http.MethodPost, "/v1/chat/completions",
		`{"model":"gpt-4o","messages":[]}`, "application/json", nil)
	if err != nil {
		t.Fatalf("reject-policy request failed: %v", err)
	}
	defer resp.Body.Close()
	assertResponseStatus(t, resp, http.StatusBadRequest)
	if n := h.litellm.RecordedCount(); n != 0 {
		t.Errorf("upstream received %d requests, want 0 (missing project must reject before proxying)", n)
	}

	// Positive control: supplying the project header passes the policy and is
	// forwarded.
	resp, err = h.authedRequest(http.MethodPost, "/v1/chat/completions",
		`{"model":"gpt-4o","messages":[]}`, "application/json",
		map[string]string{"X-Project-Id": "proj-payments"})
	if err != nil {
		t.Fatalf("project-header request failed: %v", err)
	}
	defer resp.Body.Close()
	assertResponseStatus(t, resp, http.StatusOK)
	if reqs := h.litellm.WaitForRequests(1, 2*time.Second); len(reqs) != 1 {
		t.Fatalf("upstream received %d requests, want 1", len(reqs))
	}
}
