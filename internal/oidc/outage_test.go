package oidc

// Regression tests for the e2e "issuer outage" scenario (docker compose
// stop/start of the OIDC provider, reported from the Pocket ID flight): the
// issuer comes back with the SAME kid, and the companion must recover
// promptly instead of rejecting valid tokens with invalid_signature until the
// next periodic JWKS refresh.
//
// The decisive variant is a re-provisioned key under a stable kid: the token
// verifies against the LIVE JWKS but not against the STALE cached key. That
// path is only exercised when the background refresh interval is long
// (production default 15m), so these tests pin JWKSRefreshInterval high to
// keep the on-demand path the only route to recovery.

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/rafaelkallis/litellm-oidc/internal/testutil"
)

// outageIssuer is an OIDC issuer that can actually be stopped (listener
// closed, connections refused) and restarted on the SAME port with the same
// or a replaced key — like a stopped-and-started container. httptest.Server
// cannot do this (Close frees the port), so the mux is driven by a plain
// net.Listener under the test's control.
type outageIssuer struct {
	t        *testing.T
	key      *testutil.RSAKeyPair
	kid      string // kid advertised in discovery/JWKS (may differ from key.KID)
	aud      string
	mux      *http.ServeMux
	ln       net.Listener
	srv      *http.Server
	addr     string // fixed across restarts, so the issuer URL never changes
	mu       sync.Mutex
	up       bool
	hits     int
	jwksNext func(http.ResponseWriter) // if set, the JWKS handler delegates to it
}

func newOutageIssuer(t *testing.T, seed string) *outageIssuer {
	t.Helper()
	key := testutil.MustNewDeterministicRSAKeyPair("outage-" + seed)
	o := &outageIssuer{t: t, key: key, kid: key.KID, aud: "litellm-gateway"}
	o.mux = http.NewServeMux()
	o.mux.HandleFunc("/.well-known/openid-configuration", o.handleDiscovery)
	o.mux.HandleFunc("/jwks.json", o.handleJWKS)
	o.listen()
	t.Cleanup(o.Stop)
	return o
}

func (o *outageIssuer) listen() {
	o.t.Helper()
	// First bind picks an ephemeral port; every restart rebinds the SAME
	// address (Go sets SO_REUSEADDR, so rebinding after Close works).
	o.mu.Lock()
	addr := o.addr
	o.mu.Unlock()
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		o.t.Fatalf("outage issuer listen on %s: %v", addr, err)
	}
	// The Serve goroutine gets the listener and server as locals so it never
	// reads the mutable o.ln/o.srv fields concurrently with a later restart
	// overwriting them. The fields themselves are published under mu so Stop
	// can snapshot them without racing the restart.
	srv := &http.Server{Handler: o.mux, ReadHeaderTimeout: 2 * time.Second}
	o.mu.Lock()
	o.addr = ln.Addr().String()
	o.up = true
	o.ln = ln
	o.srv = srv
	o.mu.Unlock()
	go func() { _ = srv.Serve(ln) }()
}

// URL is the issuer's base URL. Constant across stop/start cycles.
func (o *outageIssuer) URL() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return "http://" + o.addr
}

// Stop tears the issuer down the way a stopped container is: the listener is
// closed, so connections are refused rather than answered with 500s.
func (o *outageIssuer) Stop() {
	o.mu.Lock()
	up := o.up
	ln := o.ln
	srv := o.srv
	o.mu.Unlock()
	if !up {
		return
	}
	_ = ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	o.mu.Lock()
	o.up = false
	o.mu.Unlock()
}

// Start brings the issuer back up on the same port.
func (o *outageIssuer) Start() { o.listen() }

// JWKSFetches reports how many JWKS requests actually reached the issuer.
func (o *outageIssuer) JWKSFetches() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.hits
}

// jwkDoc is the issuer's key as a JWK, advertised under o.kid (which may
// differ from the underlying key pair's own KID — that is the stable-kid
// re-provision case).
func (o *outageIssuer) jwkDoc() map[string]any {
	jwk := o.key.JWK()
	jwk["kid"] = o.kid
	return jwk
}

func (o *outageIssuer) handleDiscovery(w http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer":   o.URL(),
		"jwks_uri": o.URL() + "/jwks.json",
	})
}

func (o *outageIssuer) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	o.mu.Lock()
	up := o.up
	o.hits++
	next := o.jwksNext
	o.mu.Unlock()
	if next != nil {
		next(w)
		return
	}
	if !up {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	o.writeJWKS(w)
}

// writeJWKS serves the current key document with a 200 status.
func (o *outageIssuer) writeJWKS(w http.ResponseWriter) {
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{o.jwkDoc()}})
}

// Token mints a token signed by the issuer's current key with the kid header
// the issuer advertises (kidOverride empty means o.kid).
func (o *outageIssuer) Token(ttl time.Duration, kidOverride string) string {
	o.t.Helper()
	return testutil.MustMintToken(testutil.TokenOptions{
		Key:       o.key,
		KeyID:     kidOverride,
		Issuer:    o.URL(),
		Audience:  []string{o.aud},
		Subject:   "user-outage",
		ExpiresIn: ttl,
	})
}

// newOutageValidator builds a validator pointed at the outage issuer with a
// production-like LONG refresh interval by default, so recovery cannot come
// from the background loop; tests that specifically exercise the loop's
// retry behavior override it.
func newOutageValidator(t *testing.T, issuer *outageIssuer, mutate func(*Options)) *Validator {
	t.Helper()
	opts := Options{
		IssuerURL:              issuer.URL(),
		Audiences:              []string{issuer.aud},
		ClockSkew:              30 * time.Second,
		FetchTimeout:           2 * time.Second,
		JWKSRefreshInterval:    time.Hour,
		JWKSMinRefreshCooldown: 500 * time.Millisecond,
	}
	if mutate != nil {
		mutate(&opts)
	}
	val := New(context.Background(), opts, slog.New(testutil.NewLogCapture().NewJSONHandler(0)))
	t.Cleanup(val.Close)
	return val
}

// waitReady polls the validator's readiness signal until the initial JWKS
// load has succeeded or the deadline expires. New starts that load in a
// background goroutine and returns immediately, so a test that expects a
// pre-outage token to be accepted must synchronize on Ready() instead of
// racing it (otherwise ParseAndValidate can return ErrNotReady under -race).
func waitReady(t *testing.T, val *Validator) {
	t.Helper()
	const within = 2 * time.Second
	deadline := time.Now().Add(within)
	for !val.Ready() {
		if time.Now().After(deadline) {
			t.Fatalf("validator not Ready within %v (initial JWKS load did not complete)", within)
		}
		time.Sleep(time.Millisecond)
	}
}

// waitAccept polls ParseAndValidate until the token is accepted or the
// deadline expires, returning the last error.
func waitAccept(t *testing.T, val *Validator, token string, within time.Duration) error {
	t.Helper()
	deadline := time.Now().Add(within)
	var lastErr error
	for {
		_, err := val.ParseAndValidate(token)
		if err == nil {
			return nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			return lastErr
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestRecoverAfterIssuerOutageWithSameKid is the literal e2e stage-3 shape:
// validate OK, stop the issuer, bring it back up with the same deterministic
// key and kid, and validation of a valid token must keep working throughout —
// the cached key still matches, so no fetch is needed at all.
func TestRecoverAfterIssuerOutageWithSameKid(t *testing.T) { // TC-AUTH-12 (outage half)
	issuer := newOutageIssuer(t, "same")
	val := newOutageValidator(t, issuer, nil)
	waitReady(t, val)

	token := issuer.Token(15*time.Minute, "")
	if _, err := val.ParseAndValidate(token); err != nil {
		t.Fatalf("pre-outage valid token rejected: %v", err)
	}

	issuer.Stop()
	if _, err := val.ParseAndValidate(token); err != nil {
		t.Fatalf("valid token rejected while issuer is down (cached keys were evicted?): %v", err)
	}

	issuer.Start()
	if _, err := val.ParseAndValidate(token); err != nil {
		t.Fatalf("valid token rejected after issuer restart with same kid: %v", err)
	}
}

// TestRecoverAfterIssuerOutageWithRotatedKid covers the restart variant where
// the restarted issuer publishes a DIFFERENT kid: the cached kid stops
// matching and recovery must come from the on-demand unknown-kid refresh.
func TestRecoverAfterIssuerOutageWithRotatedKid(t *testing.T) {
	issuer := newOutageIssuer(t, "rotated")
	val := newOutageValidator(t, issuer, nil)
	waitReady(t, val)

	if _, err := val.ParseAndValidate(issuer.Token(15*time.Minute, "")); err != nil {
		t.Fatalf("pre-outage valid token rejected: %v", err)
	}
	// Let the cooldown window pass so the on-demand refresh after the
	// restart is not suppressed.
	time.Sleep(600 * time.Millisecond)

	issuer.Stop()
	newKey := testutil.MustNewRSAKeyPair()
	issuer.key = newKey
	issuer.kid = newKey.KID
	issuer.Start()

	if err := waitAccept(t, val, issuer.Token(15*time.Minute, ""), 3*time.Second); err != nil {
		t.Fatalf("token with re-provisioned kid not accepted after issuer restart: %v", err)
	}
}

// TestRecoverAfterStableKidReprovision is THE regression from the bug
// report: the issuer restarts with the same kid but different key material
// (deterministic kid, re-generated key). Tokens verify against the live JWKS
// but not against the stale cached key. The validator must refresh on the
// signature failure and accept the token promptly, not wait for the
// periodic refresh interval.
func TestRecoverAfterStableKidReprovision(t *testing.T) {
	issuer := newOutageIssuer(t, "reprovision")
	val := newOutageValidator(t, issuer, nil) // interval 1h: only on-demand recovery can work
	waitReady(t, val)

	if _, err := val.ParseAndValidate(issuer.Token(15*time.Minute, "")); err != nil {
		t.Fatalf("pre-outage valid token rejected: %v", err)
	}
	time.Sleep(600 * time.Millisecond) // cooldown elapsed

	// "Restart" with a freshly generated key under the SAME advertised kid.
	issuer.Stop()
	newKey := testutil.MustNewRSAKeyPair()
	issuer.key = newKey
	issuer.kid = newKey.KID // the new key's own kid, served in JWKS + kid header
	issuer.Start()

	if err := waitAccept(t, val, issuer.Token(15*time.Minute, ""), 3*time.Second); err != nil {
		t.Fatalf("token signed by re-provisioned key not accepted after issuer restart: %v", err)
	}
}

// TestSignatureFailureOnCachedKidTriggersRefresh pins the mechanism directly,
// without an outage: a token whose kid IS cached but whose signature fails
// (issuer swapped key material under the same kid) must trigger a bounded
// on-demand refresh and then validate.
func TestSignatureFailureOnCachedKidTriggersRefresh(t *testing.T) {
	issuer := newOutageIssuer(t, "swap")
	val := newOutageValidator(t, issuer, nil)
	waitReady(t, val)

	if _, err := val.ParseAndValidate(issuer.Token(15*time.Minute, "")); err != nil {
		t.Fatalf("pre-outage valid token rejected: %v", err)
	}
	before := issuer.JWKSFetches()
	time.Sleep(600 * time.Millisecond) // cooldown elapsed

	// Swap the key material under the SAME advertised kid. Tokens are minted
	// with the advertised kid so the header kid stays cached.
	oldKID := issuer.kid
	newKey := testutil.MustNewRSAKeyPair()
	issuer.key = newKey
	issuer.kid = oldKID

	// Token signed by the NEW key but carrying the cached kid: signature
	// fails against the stale cached key, refresh must fetch the new one.
	if err := waitAccept(t, val, issuer.Token(15*time.Minute, oldKID), 3*time.Second); err != nil {
		t.Fatalf("same-kid re-provisioned key not accepted after on-demand refresh: %v", err)
	}
	if got := issuer.JWKSFetches(); got <= before {
		t.Fatalf("signature failure against cached kid did not trigger a JWKS refresh (hits %d -> %d)", before, got)
	}
}

// TestUnreadyValidatorRecoversAfterIssuerOutage covers the second reported
// symptom: the issuer is down at companion startup, the initial load fails,
// and the validator must become Ready promptly after the issuer returns —
// not at the next periodic tick a full refresh interval away.
func TestUnreadyValidatorRecoversAfterIssuerOutage(t *testing.T) {
	issuer := newOutageIssuer(t, "startup")
	val := newOutageValidator(t, issuer, nil) // interval 1h

	issuer.Stop()
	token := issuer.Token(15*time.Minute, "")

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if val.Ready() {
			t.Fatal("Ready became true while the issuer was down")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := val.ParseAndValidate(token); !isAuthReject(err) {
		t.Fatalf("err = %v, want rejection while issuer is down", err)
	}

	issuer.Start()
	if err := waitAccept(t, val, token, 8*time.Second); err != nil {
		t.Fatalf("validator did not recover after issuer restart: %v", err)
	}
	if !val.Ready() {
		t.Fatal("token accepted but Ready() still false")
	}
}

// TestCooldownGuardsSignatureFailureRefreshes keeps the storm guard honest
// after the fix: repeated signature failures for a cached kid within the
// cooldown must not hammer the JWKS endpoint (TC-AUTH-11 analogue for the
// same-kid path).
func TestCooldownGuardsSignatureFailureRefreshes(t *testing.T) {
	issuer := newOutageIssuer(t, "storm")
	val := newOutageValidator(t, issuer, nil) // cooldown 500ms
	waitReady(t, val)

	if _, err := val.ParseAndValidate(issuer.Token(15*time.Minute, "")); err != nil {
		t.Fatalf("pre-outage valid token rejected: %v", err)
	}

	// Advertise the same kid but with key material that signs nothing we
	// accept: every request fails signature verification and wants a
	// refresh.
	oldKID := issuer.kid
	issuer.key = testutil.MustNewRSAKeyPair()
	issuer.kid = oldKID
	// Token signed by a third key that is never published, carrying the
	// cached kid.
	foreign := testutil.MustNewRSAKeyPair()
	badToken := testutil.MustMintToken(testutil.TokenOptions{
		Key:       foreign,
		KeyID:     oldKID,
		Issuer:    issuer.URL(),
		Audience:  []string{issuer.aud},
		Subject:   "user-outage",
		ExpiresIn: 15 * time.Minute,
	})

	for i := 0; i < 20; i++ {
		if _, err := val.ParseAndValidate(badToken); !isAuthReject(err) {
			t.Fatalf("request %d: err = %v, want rejection", i, err)
		}
	}
	// Startup (1) + at most one on-demand refresh within the cooldown.
	if got := issuer.JWKSFetches(); got > 2 {
		t.Fatalf("JWKS fetched %d times for 20 same-kid signature failures within cooldown, want <= 2", got)
	}
}

// TestOutageFetchesBoundedWhileIssuerDown keeps the storm guard during a
// genuine outage: rejected unknown-kid requests must be rate-limited while
// the issuer is down, not each perform a JWKS fetch attempt.
func TestOutageFetchesBoundedWhileIssuerDown(t *testing.T) {
	issuer := newOutageIssuer(t, "outage-storm")
	val := newOutageValidator(t, issuer, nil) // cooldown 500ms
	waitReady(t, val)

	if _, err := val.ParseAndValidate(issuer.Token(15*time.Minute, "")); err != nil {
		t.Fatalf("pre-outage valid token rejected: %v", err)
	}

	issuer.Stop()
	// Fresh key: kid unknown to the cache, so every request wants an
	// on-demand refresh that fails (connection refused).
	token := testutil.MustMintToken(testutil.TokenOptions{
		Key:       testutil.MustNewRSAKeyPair(),
		Issuer:    issuer.URL(),
		Audience:  []string{issuer.aud},
		Subject:   "user-outage",
		ExpiresIn: 15 * time.Minute,
	})
	for i := 0; i < 10; i++ {
		if _, err := val.ParseAndValidate(token); !isAuthReject(err) {
			t.Fatalf("request %d during outage: err = %v, want rejection", i, err)
		}
	}
	time.Sleep(600 * time.Millisecond) // cooldown elapses
	for i := 0; i < 10; i++ {
		if _, err := val.ParseAndValidate(token); !isAuthReject(err) {
			t.Fatalf("request %d during outage: err = %v, want rejection", i, err)
		}
	}
	// Startup (1) + one on-demand attempt per cooldown window (2 windows).
	if got := issuer.JWKSFetches(); got > 6 {
		t.Fatalf("JWKS fetched %d times during outage for 20 failed requests, want <= 6", got)
	}
}

// TestSameKidReprovisionWithinCooldownNoPriorRefresh reproduces the e2e
// config-restore flight edge case that the first recovery fix did not close:
// the issuer restarts shortly after companion startup (outage shorter than
// the minimum cooldown, NO refresh attempted during the outage), so the
// cooldown is still armed by the STARTUP fetch when the first post-restart
// token arrives. The signature failure against the cached kid is positive
// staleness evidence, so the on-demand refresh must waive the cooldown down
// to staleRetryThreshold and recover — not wait out the cooldown (10s in
// production) or a full refresh interval (15m).
//
// The timings are scaled down but keep the production invariant
// staleRetryThreshold < JWKSMinRefreshCooldown (here 200ms < 2s).
func TestSameKidReprovisionWithinCooldownNoPriorRefresh(t *testing.T) {
	origThreshold := staleRetryThreshold
	staleRetryThreshold = 200 * time.Millisecond
	t.Cleanup(func() { staleRetryThreshold = origThreshold })

	issuer := newOutageIssuer(t, "cooldown")
	val := newOutageValidator(t, issuer, func(o *Options) {
		o.JWKSRefreshInterval = time.Hour          // no recovery from the loop
		o.JWKSMinRefreshCooldown = 2 * time.Second // armed by the startup fetch
	})
	waitReady(t, val)

	oldKID := issuer.kid
	if _, err := val.ParseAndValidate(issuer.Token(15*time.Minute, "")); err != nil {
		t.Fatalf("pre-outage valid token rejected: %v", err)
	}

	// Restart with regenerated key material under the SAME kid. No token is
	// validated while the issuer is down, so no refresh is attempted during
	// the outage window — lastAttempt stays at the startup fetch.
	issuer.Stop()
	issuer.key = testutil.MustNewRSAKeyPair()
	issuer.kid = oldKID
	issuer.Start()

	// Pin lastAttempt to now (the test would otherwise race the natural
	// elapsed time between the startup fetch and this check): a token
	// arriving while the last refresh is younger than staleRetryThreshold
	// must still be REJECTED — the waiver cannot bypass an attempt made
	// within the threshold itself (storm guard).
	val.cache.refreshMu.Lock()
	val.cache.lastAttempt = time.Now()
	val.cache.refreshMu.Unlock()
	if _, err := val.ParseAndValidate(issuer.Token(15*time.Minute, oldKID)); !isAuthReject(err) {
		t.Fatalf("err = %v, want rejection while the last refresh is younger than the staleness threshold", err)
	}

	// Once the threshold has elapsed since the startup fetch, the same
	// signature failure must trigger the waived refresh and the token must
	// be accepted — long before the 2s cooldown, and with the 1h interval
	// the background loop cannot rescue it.
	time.Sleep(250 * time.Millisecond)
	before := issuer.JWKSFetches()
	if err := waitAccept(t, val, issuer.Token(15*time.Minute, oldKID), 3*time.Second); err != nil {
		t.Fatalf("token signed by re-provisioned key not accepted within cooldown: %v", err)
	}
	if got := issuer.JWKSFetches(); got != before+1 {
		t.Fatalf("waived refresh fetched %d times, want exactly 1", got-before)
	}
}

// TestStaleWaiverKeepsSignatureFailureRefetchesBounded pins the storm-guard
// side of the waiver: with staleRetryThreshold < JWKSMinRefreshCooldown,
// sustained signature failures against a cached kid still refetch at most
// once per staleRetryThreshold — never once per request (TC-AUTH-11
// analogue for the same-kid path).
func TestStaleWaiverKeepsSignatureFailureRefetchesBounded(t *testing.T) {
	origThreshold := staleRetryThreshold
	staleRetryThreshold = 250 * time.Millisecond
	t.Cleanup(func() { staleRetryThreshold = origThreshold })

	issuer := newOutageIssuer(t, "waiver-storm")
	val := newOutageValidator(t, issuer, func(o *Options) {
		o.JWKSRefreshInterval = time.Hour
		o.JWKSMinRefreshCooldown = 2 * time.Second
	})
	waitReady(t, val)

	if _, err := val.ParseAndValidate(issuer.Token(15*time.Minute, "")); err != nil {
		t.Fatalf("pre-outage valid token rejected: %v", err)
	}

	// Key material that signs nothing we accept, under the cached kid: every
	// request fails signature verification and wants a (waived) refresh.
	oldKID := issuer.kid
	issuer.key = testutil.MustNewRSAKeyPair()
	issuer.kid = oldKID
	foreign := testutil.MustNewRSAKeyPair()
	badToken := testutil.MustMintToken(testutil.TokenOptions{
		Key:       foreign,
		KeyID:     oldKID,
		Issuer:    issuer.URL(),
		Audience:  []string{issuer.aud},
		Subject:   "user-outage",
		ExpiresIn: 15 * time.Minute,
	})

	// ~11 requests spread over ~1s: with a 250ms waiver window the refetches
	// are bounded by the window count, not the request count.
	for i := 0; i < 10; i++ {
		if _, err := val.ParseAndValidate(badToken); !isAuthReject(err) {
			t.Fatalf("request %d: err = %v, want rejection", i, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	// Startup (1) + at most one waived attempt per 250ms window across ~1s.
	if got := issuer.JWKSFetches(); got > 6 {
		t.Fatalf("JWKS fetched %d times for 10 same-kid signature failures under the waiver, want <= 6", got)
	}
}

// TestHangingFetchDoesNotStallValidation guards the fetch-timeout side of
// the report: when the issuer accepts connections but the JWKS endpoint
// never answers, a signature-failure-triggered refresh must time out at
// FetchTimeout, the cooldown must suppress the per-request refetch storm,
// and validation must recover once the endpoint answers again.
func TestHangingFetchDoesNotStallValidation(t *testing.T) {
	issuer := newOutageIssuer(t, "hang")
	val := newOutageValidator(t, issuer, nil) // cooldown 500ms, fetch timeout 2s
	waitReady(t, val)

	if _, err := val.ParseAndValidate(issuer.Token(15*time.Minute, "")); err != nil {
		t.Fatalf("pre-outage valid token rejected: %v", err)
	}

	// Swap key material under the same kid so validation fails and wants a
	// refresh, and make every JWKS response hang until released.
	oldKID := issuer.kid
	issuer.key = testutil.MustNewRSAKeyPair()
	issuer.kid = oldKID
	foreign := testutil.MustNewRSAKeyPair()
	badToken := testutil.MustMintToken(testutil.TokenOptions{
		Key:       foreign,
		KeyID:     oldKID,
		Issuer:    issuer.URL(),
		Audience:  []string{issuer.aud},
		Subject:   "user-outage",
		ExpiresIn: 15 * time.Minute,
	})

	block := make(chan struct{})
	issuer.mu.Lock()
	issuer.jwksNext = func(w http.ResponseWriter) { <-block; issuer.writeJWKS(w) }
	issuer.mu.Unlock()

	start := time.Now()
	for i := 0; i < 5; i++ {
		if _, err := val.ParseAndValidate(badToken); !isAuthReject(err) {
			t.Fatalf("request %d: err = %v, want rejection", i, err)
		}
	}
	// First request may wait out the hanging fetch (FetchTimeout); the rest
	// must be suppressed by the failure-armed cooldown, not each re-dial
	// into another hang.
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("5 rejected requests took %v; hanging fetches are not cooldown-suppressed", elapsed)
	}
	close(block)

	// Recovery: once the endpoint answers, the token signed by the new key
	// (under the same kid) must validate promptly.
	if err := waitAccept(t, val, issuer.Token(15*time.Minute, oldKID), 3*time.Second); err != nil {
		t.Fatalf("recovery after hanging fetch did not complete promptly: %v", err)
	}
}
