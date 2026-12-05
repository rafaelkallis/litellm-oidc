package oidc

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/rafaelkallis/litellm-oidc/internal/testutil"
)

// testEnv bundles a mock OIDC server, a validator pointed at it, and the
// options used to build the validator. Every TC-AUTH test starts from one.
type testEnv struct {
	t    *testing.T
	mock *testutil.MockOIDCServer
	val  *Validator
	opts Options
}

func newTestEnv(t *testing.T, mutate func(*Options)) *testEnv {
	t.Helper()
	mock := testutil.MustNewMockOIDCServer(nil)
	t.Cleanup(mock.Close)

	opts := Options{
		IssuerURL:    mock.URL(),
		Audiences:    []string{"litellm-gateway"},
		ClockSkew:    30 * time.Second,
		FetchTimeout: 5 * time.Second,
	}
	if mutate != nil {
		mutate(&opts)
	}
	val := New(context.Background(), opts, slog.New(testutil.NewLogCapture().NewJSONHandler(0)))
	t.Cleanup(val.Close)
	return &testEnv{t: t, mock: mock, val: val, opts: opts}
}

// waitReady blocks until the initial JWKS load has succeeded, failing the
// test after a generous timeout.
func (e *testEnv) waitReady() {
	e.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !e.val.Ready() {
		if time.Now().After(deadline) {
			e.t.Fatal("validator never became ready")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (e *testEnv) validToken() string {
	e.t.Helper()
	return e.mock.MustMintTokenFor("", testutil.TokenOptions{
		Issuer:    e.opts.IssuerURL,
		Audience:  e.opts.Audiences,
		Subject:   "user-123",
		ExpiresIn: 15 * time.Minute,
	})
}

// waitForJWKSFetches blocks until the mock server has recorded at least n
// JWKS hits, failing the test after a generous timeout.
func (e *testEnv) waitForJWKSFetches(n int) {
	e.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for e.mock.Requests.Count() < n {
		if time.Now().After(deadline) {
			e.t.Fatalf("timed out waiting for %d JWKS fetches; have %d", n, e.mock.Requests.Count())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// waitCooldownElapsed blocks until the cooldown window (plus a small slack)
// has passed since the last JWKS hit.
func (e *testEnv) waitCooldownElapsed() {
	e.t.Helper()
	time.Sleep(e.opts.JWKSMinRefreshCooldown + 50*time.Millisecond)
}

func TestParseAndValidateAcceptsValidToken(t *testing.T) { // TC-AUTH-01
	env := newTestEnv(t, nil)
	env.waitReady()

	claims, err := env.val.ParseAndValidate(env.validToken())
	if err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	if claims.Subject != "user-123" {
		t.Errorf("sub = %q, want user-123", claims.Subject)
	}
	if len(claims.Audience) != 1 || claims.Audience[0] != "litellm-gateway" {
		t.Errorf("aud = %v, want [litellm-gateway]", claims.Audience)
	}
	if claims.Issuer != env.opts.IssuerURL {
		t.Errorf("iss = %q, want %q", claims.Issuer, env.opts.IssuerURL)
	}
	if claims.ExpiresAt.IsZero() {
		t.Error("exp not parsed")
	}
}

func TestParseAndValidateMissingToken(t *testing.T) { // TC-AUTH-02
	env := newTestEnv(t, nil)
	env.waitReady()

	if _, err := env.val.ParseAndValidate(""); !errors.Is(err, ErrMissingToken) {
		t.Fatalf("err = %v, want ErrMissingToken", err)
	}
}

func TestParseAndValidateMalformedTokens(t *testing.T) { // TC-AUTH-03
	env := newTestEnv(t, nil)
	env.waitReady()

	cases := []struct {
		name  string
		token string
	}{
		// Note: the empty string is covered by TestParseAndValidateMissingToken
		// (ErrMissingToken); here we cover structurally broken tokens.
		{"not-a-jwt", "not-a-jwt"},
		{"two-segments", "aaa.bbb"},
		{"bad-base64-header", "!!!.!!!.!!!"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := env.val.ParseAndValidate(tc.token); !errors.Is(err, ErrMalformed) {
				t.Fatalf("err = %v, want ErrMalformed", err)
			}
		})
	}
}

func TestParseAndValidateRejectsNonRS256(t *testing.T) {
	env := newTestEnv(t, nil)
	env.waitReady()

	// Build an HS256 token by hand (testutil.MintToken always signs with
	// the RSA method it constructs the token with, so it cannot produce a
	// genuinely HMAC-signed token).
	claims := jwt.MapClaims{"iss": env.opts.IssuerURL, "aud": env.opts.Audiences, "exp": time.Now().Add(15 * time.Minute).Unix()}
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte("test-secret"))
	if err != nil {
		t.Fatalf("mint HS256 token: %v", err)
	}
	if _, err := env.val.ParseAndValidate(token); !errors.Is(err, ErrMalformed) {
		t.Fatalf("err = %v, want ErrMalformed for HS256", err)
	}
}

func TestParseAndValidateWrongKeySignature(t *testing.T) { // TC-AUTH-04
	env := newTestEnv(t, nil)
	env.waitReady()

	// Signed by a key never registered in the mock's JWKS; the on-demand
	// refresh also cannot find it.
	token := testutil.MustMintWrongKeyToken(testutil.TokenOptions{
		Issuer:    env.opts.IssuerURL,
		Audience:  env.opts.Audiences,
		ExpiresIn: 15 * time.Minute,
	})
	if _, err := env.val.ParseAndValidate(token); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("err = %v, want ErrInvalidSignature", err)
	}
}

func TestParseAndValidateExpiredToken(t *testing.T) { // TC-AUTH-05
	env := newTestEnv(t, nil)
	env.waitReady()

	token := env.mock.MustMintTokenFor("", testutil.TokenOptions{
		Issuer:    env.opts.IssuerURL,
		Audience:  env.opts.Audiences,
		ExpiresIn: -1 * time.Hour, // well beyond the 30s skew
	})
	if _, err := env.val.ParseAndValidate(token); !errors.Is(err, ErrExpired) {
		t.Fatalf("err = %v, want ErrExpired", err)
	}
}

func TestParseAndValidateNotYetValidToken(t *testing.T) { // TC-AUTH-06
	env := newTestEnv(t, nil)
	env.waitReady()

	token := env.mock.MustMintTokenFor("", testutil.TokenOptions{
		Issuer:      env.opts.IssuerURL,
		Audience:    env.opts.Audiences,
		NotBeforeIn: 5 * time.Minute, // beyond the 30s skew
	})
	if _, err := env.val.ParseAndValidate(token); !errors.Is(err, ErrNotYetValid) {
		t.Fatalf("err = %v, want ErrNotYetValid", err)
	}
}

func TestParseAndValidateIssuerMismatch(t *testing.T) { // TC-AUTH-07
	env := newTestEnv(t, nil)
	env.waitReady()

	token := env.mock.MustMintTokenFor("", testutil.TokenOptions{
		Issuer:    "https://evil.example.com",
		Audience:  env.opts.Audiences,
		ExpiresIn: 15 * time.Minute,
	})
	if _, err := env.val.ParseAndValidate(token); !errors.Is(err, ErrIssuerMismatch) {
		t.Fatalf("err = %v, want ErrIssuerMismatch", err)
	}
}

func TestParseAndValidateAudienceMismatch(t *testing.T) { // TC-AUTH-08
	env := newTestEnv(t, nil)
	env.waitReady()

	token := env.mock.MustMintTokenFor("", testutil.TokenOptions{
		Issuer:    env.opts.IssuerURL,
		Audience:  []string{"other-audience"},
		ExpiresIn: 15 * time.Minute,
	})
	if _, err := env.val.ParseAndValidate(token); !errors.Is(err, ErrAudienceMismatch) {
		t.Fatalf("err = %v, want ErrAudienceMismatch", err)
	}
}

func TestParseAndValidateAcceptsArrayAudience(t *testing.T) {
	env := newTestEnv(t, nil)
	env.waitReady()

	// aud as a multi-element array containing a configured audience.
	token := env.mock.MustMintTokenFor("", testutil.TokenOptions{
		Issuer:    env.opts.IssuerURL,
		Audience:  []string{"another-app", "litellm-gateway"},
		ExpiresIn: 15 * time.Minute,
	})
	if _, err := env.val.ParseAndValidate(token); err != nil {
		t.Fatalf("array aud rejected: %v", err)
	}
}
