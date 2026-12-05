package oidc

import (
	"errors"
	"testing"
	"time"

	"github.com/rafaelkallis/litellm-oidc/internal/testutil"
)

func TestJWKSFetchesOnceAcrossSequentialRequests(t *testing.T) { // TC-AUTH-09
	env := newTestEnv(t, nil)
	env.waitReady()
	env.mock.Requests.Reset()

	for i := 0; i < 20; i++ {
		if _, err := env.val.ParseAndValidate(env.validToken()); err != nil {
			t.Fatalf("request %d rejected: %v", i, err)
		}
	}

	if got := env.mock.Requests.Count(); got != 0 {
		t.Fatalf("JWKS fetched %d times during 20 sequential requests, want 0", got)
	}
}

func TestUnknownKidTriggersImmediateRefresh(t *testing.T) { // TC-AUTH-10
	env := newTestEnv(t, nil)
	env.waitReady()

	// Rotate: the old key is removed and a brand-new key becomes the only
	// signing key on the mock server.
	newKey := testutil.MustNewRSAKeyPair()
	oldKey, err := env.mock.SigningKey("")
	if err != nil {
		t.Fatalf("no signing key on mock server: %v", err)
	}
	env.mock.Keys().Rotate(oldKey.KID, newKey)
	env.mock.Requests.Reset()

	token := env.mock.MustMintTokenFor(newKey.KID, testutil.TokenOptions{
		Issuer:    env.opts.IssuerURL,
		Audience:  env.opts.Audiences,
		Subject:   "user-123",
		ExpiresIn: 15 * time.Minute,
	})

	claims, err := env.val.ParseAndValidate(token)
	if err != nil {
		t.Fatalf("token with rotated kid rejected: %v", err)
	}
	if claims.Subject != "user-123" {
		t.Errorf("sub = %q, want user-123", claims.Subject)
	}

	// The miss must have caused exactly one on-demand refresh.
	if got := env.mock.Requests.Count(); got != 1 {
		t.Fatalf("JWKS fetched %d times after rotation, want 1", got)
	}
}

func TestRefreshCooldownThrottlesRefreshStorm(t *testing.T) { // TC-AUTH-11
	env := newTestEnv(t, func(o *Options) {
		o.JWKSMinRefreshCooldown = 500 * time.Millisecond
	})
	env.waitReady()
	env.mock.Requests.Reset()

	// 20 sequential requests, all carrying a kid the server does not know
	// and never will.
	token := testutil.MustMintWrongKeyToken(testutil.TokenOptions{
		Issuer:    env.opts.IssuerURL,
		Audience:  env.opts.Audiences,
		ExpiresIn: 15 * time.Minute,
	})
	for i := 0; i < 20; i++ {
		if _, err := env.val.ParseAndValidate(token); !isAuthReject(err) {
			t.Fatalf("request %d: err = %v, want a rejection", i, err)
		}
	}

	// Startup (1) + at most one on-demand refresh within the cooldown.
	if got := env.mock.Requests.Count(); got > 2 {
		t.Fatalf("JWKS fetched %d times for 20 unknown-kid requests within cooldown, want <= 2", got)
	}
}

func TestFailedRefreshKeepsCachedKeys(t *testing.T) { // TC-AUTH-12 (runtime half)
	env := newTestEnv(t, nil)
	env.waitReady()

	token := env.validToken()

	// JWKS starts failing: previously cached keys must keep working.
	env.mock.SetFault(testutil.FaultJWKS500)
	if _, err := env.val.ParseAndValidate(token); err != nil {
		t.Fatalf("valid token rejected while JWKS is down: %v", err)
	}

	// Recovery works again.
	env.mock.SetFault(testutil.FaultNone)
	env.waitCooldownElapsed()
	oldKey, err := env.mock.SigningKey("")
	if err != nil {
		t.Fatalf("no signing key on mock server: %v", err)
	}
	env.mock.Keys().Rotate(oldKey.KID, testutil.MustNewRSAKeyPair())
	if _, err := env.val.ParseAndValidate(env.mock.MustMintTokenFor("", testutil.TokenOptions{
		Issuer:    env.opts.IssuerURL,
		Audience:  env.opts.Audiences,
		ExpiresIn: 15 * time.Minute,
	})); err != nil {
		t.Fatalf("token after recovery rejected: %v", err)
	}
}

func TestJWKSUnavailableAtStartupKeepsNotReady(t *testing.T) { // TC-AUTH-12 (startup half)
	env := newTestEnv(t, nil)
	env.mock.SetFault(testutil.FaultJWKS500)

	// The initial load fails; Ready must stay false and no keys are cached.
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if env.val.Ready() {
			t.Fatal("Ready became true although the initial JWKS fetch failed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := env.val.ParseAndValidate(env.validToken()); !isAuthReject(err) {
		t.Fatalf("err = %v, want a rejection while unready", err)
	}
}

// isAuthReject reports whether err is one of the auth-rejection sentinels
// (anything a 401 would be built from).
func isAuthReject(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, ErrMissingToken) ||
		errors.Is(err, ErrMalformed) ||
		errors.Is(err, ErrInvalidSignature) ||
		errors.Is(err, ErrExpired) ||
		errors.Is(err, ErrNotYetValid) ||
		errors.Is(err, ErrIssuerMismatch) ||
		errors.Is(err, ErrAudienceMismatch) ||
		errors.Is(err, ErrNotReady)
}
