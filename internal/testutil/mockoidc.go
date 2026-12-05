package testutil

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path"
	"sync"
	"time"
)

// FaultMode describes a failure the MockOIDCServer can inject to exercise
// the service's JWKS refresh/backoff paths.
type FaultMode int

const (
	// FaultNone serves discovery and JWKS normally.
	FaultNone FaultMode = iota
	// FaultJWKS500 makes the JWKS endpoint return HTTP 500.
	FaultJWKS500
	// FaultJWKSNoKey makes the JWKS endpoint return an empty key set, as if
	// every key had been removed.
	FaultJWKSNoKey
	// FaultDiscovery500 makes the discovery endpoint return HTTP 500.
	FaultDiscovery500
	// FaultDiscoveryMalformed makes the discovery endpoint return invalid
	// JSON with a 200 status.
	FaultDiscoveryMalformed
	// FaultJWKSMalformed makes the JWKS endpoint return invalid JSON with a
	// 200 status.
	FaultJWKSMalformed
	// FaultStaleCacheHeaders makes the JWKS endpoint send long max-age Cache-
	// Control and a stale Expires header, to test cache-header handling.
	FaultStaleCacheHeaders
)

// MockOIDCServer is an in-process OIDC provider (issuer) backed by
// httptest.Server. It serves OpenID discovery metadata pointing at itself
// and a JWKS endpoint backed by a mutable KeySet, so tests can simulate key
// rotation, key removal, and upstream faults.
type MockOIDCServer struct {
	server *httptest.Server
	keys   *KeySet

	mu             sync.Mutex
	fault          FaultMode
	jwksPath       string
	discoveryDelay time.Duration
	jwksDelay      time.Duration

	// Requests counts JWKS endpoint hits; useful for asserting that refresh
	// happens on unknown kid and is rate-limited afterwards.
	Requests JWKSRequestLog
}

// JWKSRequestLog records the times at which the JWKS endpoint was hit.
type JWKSRequestLog struct {
	mu    sync.Mutex
	times []time.Time
}

// Count returns the number of recorded hits.
func (l *JWKSRequestLog) Count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.times)
}

// Record appends a hit.
func (l *JWKSRequestLog) Record(t time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.times = append(l.times, t)
}

// Reset clears the log.
func (l *JWKSRequestLog) Reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.times = nil
}

// NewMockOIDCServer starts a mock OIDC provider. If keys is nil, a fresh
// random key is generated and registered so the server is immediately
// usable; access it via Keys(). The returned server is already serving.
func NewMockOIDCServer(keys *KeySet) (*MockOIDCServer, error) {
	if keys == nil {
		kp, err := NewRSAKeyPair()
		if err != nil {
			return nil, fmt.Errorf("testutil: generate default mock OIDC key: %w", err)
		}
		keys = NewKeySetWith(kp)
	}
	m := &MockOIDCServer{
		keys:     keys,
		jwksPath: "/.well-known/jwks.json",
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", m.handleDiscovery)
	mux.HandleFunc(m.jwksPath, m.handleJWKS)
	m.server = httptest.NewServer(mux)
	return m, nil
}

// MustNewMockOIDCServer is NewMockOIDCServer but panics on error. Intended
// for tests only.
func MustNewMockOIDCServer(keys *KeySet) *MockOIDCServer {
	m, err := NewMockOIDCServer(keys)
	if err != nil {
		panic(err)
	}
	return m
}

// URL is the mock issuer's base URL (e.g. http://127.0.0.1:port). Use it as
// oidc.issuer_url in the service under test.
func (m *MockOIDCServer) URL() string { return m.server.URL }

// DiscoveryURL is the full discovery document URL.
func (m *MockOIDCServer) DiscoveryURL() string {
	return m.URL() + "/.well-known/openid-configuration"
}

// JWKSURL is the full JWKS URL advertised by the discovery document.
func (m *MockOIDCServer) JWKSURL() string { return m.URL() + m.jwksPath }

// Keys exposes the mutable key set backing the JWKS endpoint.
func (m *MockOIDCServer) Keys() *KeySet { return m.keys }

// SigningKey returns the key the mock would sign with by default: the key
// registered under kid, or its first key when kid is empty.
func (m *MockOIDCServer) SigningKey(kid string) (*RSAKeyPair, error) {
	if kid == "" {
		all := m.keys.All()
		if len(all) == 0 {
			return nil, fmt.Errorf("testutil: mock OIDC server has no registered keys")
		}
		return all[0], nil
	}
	key, ok := m.keys.Lookup(kid)
	if !ok {
		return nil, fmt.Errorf("testutil: kid %q not registered in mock OIDC server", kid)
	}
	return key, nil
}

// SetFault switches the injected failure mode.
func (m *MockOIDCServer) SetFault(f FaultMode) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fault = f
}

// SetDiscoveryDelay makes every discovery response wait for d before being
// written, to exercise short metadata-fetch timeouts.
func (m *MockOIDCServer) SetDiscoveryDelay(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.discoveryDelay = d
}

// SetJWKSDelay makes every JWKS response wait for d before being written,
// to exercise JWKS fetch timeouts.
func (m *MockOIDCServer) SetJWKSDelay(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.jwksDelay = d
}

// SetJWKSPath overrides the JWKS endpoint path (the discovery document
// follows). Must be called with a leading slash.
func (m *MockOIDCServer) SetJWKSPath(p string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.jwksPath = path.Clean("/" + p)
}

// Close shuts the server down.
func (m *MockOIDCServer) Close() { m.server.Close() }

func (m *MockOIDCServer) currentFault() FaultMode {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.fault
}

func (m *MockOIDCServer) currentJWKSPath() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.jwksPath
}

func (m *MockOIDCServer) handleDiscovery(w http.ResponseWriter, _ *http.Request) {
	m.mu.Lock()
	delay := m.discoveryDelay
	m.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	switch m.currentFault() {
	case FaultDiscovery500:
		http.Error(w, "discovery unavailable", http.StatusInternalServerError)
		return
	case FaultDiscoveryMalformed:
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{not json"))
		return
	}
	doc := map[string]any{
		"issuer":                                m.URL(),
		"jwks_uri":                              m.URL() + m.currentJWKSPath(),
		"id_token_signing_alg_values_supported": []string{"RS256"},
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(doc)
}

func (m *MockOIDCServer) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	m.Requests.Record(time.Now())

	m.mu.Lock()
	delay := m.jwksDelay
	m.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}

	fault := m.currentFault()
	switch fault {
	case FaultJWKS500:
		http.Error(w, "jwks unavailable", http.StatusInternalServerError)
		return
	case FaultJWKSMalformed:
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys": [`))
		return
	}

	doc := m.keys.JWKS()
	if fault == FaultJWKSNoKey {
		doc = map[string]any{"keys": []any{}}
	}

	w.Header().Set("Content-Type", "application/json")
	switch fault {
	case FaultStaleCacheHeaders:
		// Encourage an aggressive, long-lived cache: one hour max-age plus a
		// far-future Expires.
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Header().Set("Expires", time.Now().Add(time.Hour).UTC().Format(http.TimeFormat))
	}
	_ = json.NewEncoder(w).Encode(doc)
}

// MintTokenFor is a convenience that mints a token signed by one of the
// server's registered keys. If kid is empty, the first key in the set is
// used. (The Must wrapper lives here rather than in jwt.go because it needs
// the server receiver.)
func (m *MockOIDCServer) MintTokenFor(kid string, opts TokenOptions) (string, error) {
	var key *RSAKeyPair
	if kid == "" {
		all := m.keys.All()
		if len(all) == 0 {
			return "", fmt.Errorf("testutil: mock OIDC server has no registered keys")
		}
		key = all[0]
	} else {
		var ok bool
		key, ok = m.keys.Lookup(kid)
		if !ok {
			return "", fmt.Errorf("testutil: kid %q not registered in mock OIDC server", kid)
		}
	}
	opts.Key = key
	return MintToken(opts)
}

// MustMintTokenFor is MintTokenFor but panics on error. Intended for tests
// only.
func (m *MockOIDCServer) MustMintTokenFor(kid string, opts TokenOptions) string {
	s, err := m.MintTokenFor(kid, opts)
	if err != nil {
		panic(err)
	}
	return s
}
