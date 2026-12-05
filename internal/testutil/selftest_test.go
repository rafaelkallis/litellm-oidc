package testutil

import (
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// TestSelfValidateMintedTokenAgainstMockJWKS is the core proof: mint a token
// signed by a key registered in the mock OIDC server, fetch its JWKS, build
// a jwt/v5 keyfunc from that JWKS, and validate iss/aud/exp/nbf — the same
// path FR-1 requires the service to implement.
func TestSelfValidateMintedTokenAgainstMockJWKS(t *testing.T) {
	mock := MustNewMockOIDCServer(nil)
	defer mock.Close()

	token := mock.MustMintTokenFor("", TokenOptions{
		Issuer:   mock.URL(),
		Audience: []string{"litellm-gateway"},
		Subject:  "user-123",
		Extra: map[string]any{
			"email":  "alice@example.com",
			"org_id": "org-1",
			"teams":  []string{"team-a", "team-b"},
			"azp":    "client-1",
		},
	})

	// Simulate the service: fetch discovery, then JWKS, then validate.
	disc := httpGetJSON(t, mock.DiscoveryURL())
	jwksURL, _ := disc["jwks_uri"].(string)
	if jwksURL != mock.JWKSURL() {
		t.Fatalf("jwks_uri = %q, want %q", jwksURL, mock.JWKSURL())
	}

	jwks := httpGetJSON(t, jwksURL)
	keyfunc := jwksKeyfuncFromDoc(t, jwks)

	parsed, err := jwt.Parse(token, keyfunc,
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithIssuer(mock.URL()),
		jwt.WithAudience("litellm-gateway"),
		jwt.WithExpirationRequired(),
	)
	if err != nil {
		t.Fatalf("token must validate against mock JWKS: %v", err)
	}
	claims := parsed.Claims.(jwt.MapClaims)
	if claims["sub"] != "user-123" {
		t.Fatalf("sub = %v, want user-123", claims["sub"])
	}
	if claims["org_id"] != "org-1" {
		t.Fatalf("org_id claim not preserved: %v", claims["org_id"])
	}
}

// TestSelfNegativeTokens exercises the failure modes FR-1 must reject.
func TestSelfNegativeTokens(t *testing.T) {
	mock := MustNewMockOIDCServer(nil)
	defer mock.Close()

	keyfunc := jwksKeyfuncFromDoc(t, httpGetJSON(t, mock.JWKSURL()))
	validate := func(token string) error {
		_, err := jwt.Parse(token, keyfunc,
			jwt.WithValidMethods([]string{"RS256"}),
			jwt.WithIssuer(mock.URL()),
			jwt.WithAudience("litellm-gateway"),
			jwt.WithExpirationRequired(),
		)
		return err
	}

	// Sign the claim-level negative cases with a key the verifier trusts so
	// rejection is attributable to the claim, not the signature.
	trusted, err := mock.SigningKey("")
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		token string
	}{
		{"expired", MustMintExpiredToken(TokenOptions{Key: trusted, Issuer: mock.URL(), Audience: []string{"litellm-gateway"}})},
		{"not yet valid", MustMintNotYetValidToken(TokenOptions{Key: trusted, Issuer: mock.URL(), Audience: []string{"litellm-gateway"}})},
		{"wrong issuer", MustMintWrongIssuerToken(TokenOptions{Key: trusted, Audience: []string{"litellm-gateway"}}, mock.URL())},
		{"wrong audience", MustMintWrongAudienceToken(TokenOptions{Key: trusted, Issuer: mock.URL()}, "litellm-gateway")},
		{"wrong key", MustMintWrongKeyToken(TokenOptions{Issuer: mock.URL(), Audience: []string{"litellm-gateway"}})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := validate(tc.token); err == nil {
				t.Fatalf("expected %s token to be rejected", tc.name)
			}
		})
	}
}

// TestSelfKeyRotation proves the mock can rotate keys mid-test: a token
// minted with the old key must stop validating once the key is rotated out
// of the JWKS.
func TestSelfKeyRotation(t *testing.T) {
	oldKey := MustNewRSAKeyPair()
	mock := MustNewMockOIDCServer(NewKeySetWith(oldKey))
	defer mock.Close()

	token := MustMintToken(TokenOptions{Key: oldKey})

	newKey := MustNewRSAKeyPair()
	removed, ok := mock.Keys().Rotate(oldKey.KID, newKey)
	if !ok || removed.KID != oldKey.KID {
		t.Fatalf("Rotate did not report removal of old kid")
	}

	_, err := jwt.Parse(token, jwksKeyfuncFromDoc(t, httpGetJSON(t, mock.JWKSURL())),
		jwt.WithValidMethods([]string{"RS256"}))
	if err == nil {
		t.Fatal("token signed by rotated-out key must no longer validate")
	}
}

// TestSelfMockLiteLLMSSERecording exercises MockLiteLLM: SSE streaming with
// per-chunk flushes and request recording with headers + body.
func TestSelfMockLiteLLMSSE(t *testing.T) {
	mock := NewMockLiteLLM()
	defer mock.Close()
	mock.SetResponse(SSEBehavior(nil))

	req, err := http.NewRequest(http.MethodPost, mock.URL()+"/v1/chat/completions?stream=true",
		strings.NewReader(`{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer sk-service-key")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request to mock LiteLLM: %v", err)
	}
	defer resp.Body.Close()

	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("Content-Type = %q, want text/event-stream", ct)
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read SSE body: %v", err)
	}
	body := string(raw)
	if !strings.Contains(body, "data: [DONE]") {
		t.Fatalf("SSE body missing [DONE] terminator:\n%s", body)
	}
	if !strings.Contains(body, `"chat.completion.chunk"`) {
		t.Fatalf("SSE body missing delta chunks:\n%s", body)
	}

	reqs := mock.WaitForRequests(1, 2*time.Second)
	if len(reqs) != 1 {
		t.Fatalf("recorded %d requests, want 1", len(reqs))
	}
	r := reqs[0]
	if r.Method != http.MethodPost || !strings.HasPrefix(r.Path, "/v1/chat/completions") {
		t.Fatalf("unexpected recorded request %s %s", r.Method, r.Path)
	}
	if got := r.Header.Get("Authorization"); got == "" {
		t.Fatal("Authorization header not recorded")
	}
	var payload map[string]any
	if err := json.Unmarshal(r.Body, &payload); err != nil {
		t.Fatalf("recorded body is not the JSON we sent: %v (%s)", err, r.BodyString())
	}
	if payload["model"] != "gpt-4o" {
		t.Fatalf("recorded model = %v, want gpt-4o", payload["model"])
	}
}

// TestSelfMockLiteLLMStatusAndChunked covers arbitrary status codes and
// chunked (non-SSE) responses.
func TestSelfMockLiteLLMStatusAndChunked(t *testing.T) {
	mock := NewMockLiteLLM()
	defer mock.Close()

	mock.SetResponse(ResponseBehavior{Status: http.StatusTooManyRequests, JSON: map[string]any{"error": "rate limited"}})
	resp, err := http.Get(mock.URL() + "/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", resp.StatusCode)
	}

	mock.SetResponse(ResponseBehavior{Chunked: []string{"par", "tial ", "data"}})
	resp2, err := http.Get(mock.URL() + "/v1/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	got, err := io.ReadAll(resp2.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "partial data" {
		t.Fatalf("chunked body = %q, want %q", got, "partial data")
	}
}

// TestSelfFaultsAndFreePort covers the fault modes and the FreePort helper.
func TestSelfFaultsAndFreePort(t *testing.T) {
	mock := MustNewMockOIDCServer(nil)
	defer mock.Close()

	mock.SetFault(FaultJWKS500)
	resp, err := http.Get(mock.JWKSURL())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("FaultJWKS500: status = %d, want 500", resp.StatusCode)
	}

	mock.SetFault(FaultDiscoveryMalformed)
	resp2, err := http.Get(mock.DiscoveryURL())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if json.Valid(raw) {
		t.Fatal("FaultDiscoveryMalformed must serve invalid JSON")
	}

	port := MustFreePort()
	if port < 1 || port > 65535 {
		t.Fatalf("FreePort returned implausible port %d", port)
	}
}

// --- helpers ---

func httpGetJSON(t *testing.T, url string) map[string]any {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: status %d", url, resp.StatusCode)
	}
	var doc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatalf("GET %s: decode JSON: %v", url, err)
	}
	return doc
}

// jwksKeyfuncFromDoc builds a jwt/v5 keyfunc from a JWKS document using only
// the library's public API — the same construction the service under test
// will need.
func jwksKeyfuncFromDoc(t *testing.T, doc map[string]any) jwt.Keyfunc {
	t.Helper()
	return func(token *jwt.Token) (any, error) {
		kid, _ := token.Header["kid"].(string)
		keys, _ := doc["keys"].([]any)
		for _, k := range keys {
			jwk, _ := k.(map[string]any)
			if jwk == nil || jwk["kid"] != kid {
				continue
			}
			nStr, _ := jwk["n"].(string)
			eStr, _ := jwk["e"].(string)
			nBytes, err := base64RawURLDecode(nStr)
			if err != nil {
				return nil, err
			}
			eBytes, err := base64RawURLDecode(eStr)
			if err != nil {
				return nil, err
			}
			n := new(big.Int).SetBytes(nBytes)
			e := new(big.Int).SetBytes(eBytes)
			if !e.IsInt64() || e.Int64() > int64(^uint(0)>>1) {
				return nil, errors.New("exponent out of range")
			}
			return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
		}
		return nil, fmt.Errorf("kid %q not found in JWKS", kid)
	}
}
