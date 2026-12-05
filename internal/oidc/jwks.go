// Package oidc implements OIDC JWT authentication for litellm-oidc
// (specification.md FR-1): bearer-token validation against a Pocket ID-style
// OIDC provider, JWKS discovery/fetching, and an in-memory signing-key cache
// with background refresh and singleflight/cooldown-guarded on-demand
// refresh.
//
// The package is deliberately decoupled from internal/config: callers pass a
// plain Options struct (the Wave-2 integrator wires config.oidc into it).
package oidc

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"
)

// Defaults for Options fields the configuration schema does not carry
// (internal/config's oidc section is frozen). They can be overridden per
// instance via the corresponding Options field.
const (
	// DefaultJWKSRefreshInterval is the background refresh period.
	DefaultJWKSRefreshInterval = 15 * time.Minute
	// DefaultJWKSMinRefreshCooldown is the minimum time between two
	// on-demand (unknown-kid) refreshes.
	DefaultJWKSMinRefreshCooldown = 10 * time.Second
	// DefaultFetchTimeout bounds discovery and JWKS HTTP fetches. Short by
	// design: authentication must not hang when the identity provider is
	// slow (specification.md NFR "Reliability & Timeouts").
	DefaultFetchTimeout = 10 * time.Second
	// DefaultClockSkew allowed when comparing exp/nbf against the local
	// clock.
	DefaultClockSkew = 30 * time.Second
)

// Options configures the OIDC validator. IssuerURL is required; everything
// else has a sane default.
type Options struct {
	// IssuerURL is the expected value of the token iss claim and the base
	// URL used for discovery (IssuerURL + "/.well-known/openid-configuration").
	IssuerURL string
	// JWKSURL is an explicit JWKS endpoint. When empty it is discovered via
	// IssuerURL.
	JWKSURL string
	// Audiences the token aud claim must contain at least one of. When
	// empty the audience check is skipped.
	Audiences []string
	// JWKSRefreshInterval is the background refresh period. Default 15m.
	JWKSRefreshInterval time.Duration
	// JWKSMinRefreshCooldown is the minimum time between two on-demand
	// (unknown-kid) refreshes; it prevents refresh storms on repeated kid
	// misses. Default 10s.
	JWKSMinRefreshCooldown time.Duration
	// FetchTimeout bounds each discovery/JWKS HTTP request. Default 10s.
	FetchTimeout time.Duration
	// ClockSkew is the leeway allowed for exp/nbf comparisons. Default 30s.
	ClockSkew time.Duration
	// Clock overrides "now"; nil means time.Now. For tests.
	Clock func() time.Time
}

func (o *Options) applyDefaults() {
	if o.JWKSRefreshInterval <= 0 {
		o.JWKSRefreshInterval = DefaultJWKSRefreshInterval
	}
	if o.JWKSMinRefreshCooldown < 0 {
		o.JWKSMinRefreshCooldown = 0
	}
	if o.FetchTimeout <= 0 {
		o.FetchTimeout = DefaultFetchTimeout
	}
	if o.ClockSkew < 0 {
		o.ClockSkew = 0
	}
	if o.Clock == nil {
		o.Clock = time.Now
	}
}

// Key is a single verified RSA signing key from the JWKS document.
type Key struct {
	KID       string
	Algorithm string
	PublicKey *rsa.PublicKey
}

// algRS256 is the only signing algorithm accepted (specification.md FR-1).
const algRS256 = "RS256"

// jwksFetcher resolves the JWKS endpoint (explicit URL or OIDC discovery)
// and downloads the current signing keys.
type jwksFetcher struct {
	issuerURL string // no trailing slash
	jwksURL   string // explicit endpoint; may be empty until discovered
	client    *http.Client
}

func newJWKSFetcher(o Options) *jwksFetcher {
	return &jwksFetcher{
		issuerURL: strings.TrimRight(o.IssuerURL, "/"),
		jwksURL:   strings.TrimRight(o.JWKSURL, "/"),
		client:    &http.Client{Timeout: o.FetchTimeout},
	}
}

// discoveryDocument is the subset of the OpenID Connect discovery metadata
// (https://openid.net/specs/openid-connect-discovery-1_0.html) this package
// needs.
type discoveryDocument struct {
	Issuer  string `json:"issuer"`
	JWKSURI string `json:"jwks_uri"`
}

// fetch resolves the JWKS URL (via discovery when no explicit URL is set)
// and returns the currently published signing keys.
func (f *jwksFetcher) fetch(ctx context.Context) (map[string]*Key, error) {
	jwksURL := f.jwksURL
	if jwksURL == "" {
		doc, err := f.discover(ctx)
		if err != nil {
			return nil, err
		}
		if doc.JWKSURI == "" {
			return nil, errors.New("oidc: discovery document has no jwks_uri")
		}
		jwksURL = doc.JWKSURI
	}
	return f.fetchJWKS(ctx, jwksURL)
}

func (f *jwksFetcher) discover(ctx context.Context) (*discoveryDocument, error) {
	url := f.issuerURL + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("oidc: build discovery request: %w", err)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oidc: discovery request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidc: discovery: unexpected status %d", resp.StatusCode)
	}
	var doc discoveryDocument
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("oidc: decode discovery document: %w", err)
	}
	return &doc, nil
}

func (f *jwksFetcher) fetchJWKS(ctx context.Context, url string) (map[string]*Key, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("oidc: build jwks request: %w", err)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oidc: jwks request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidc: jwks: unexpected status %d", resp.StatusCode)
	}
	var doc struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("oidc: decode jwks document: %w", err)
	}
	keys := make(map[string]*Key, len(doc.Keys))
	for _, k := range doc.Keys {
		key, err := k.rsaKey()
		if err != nil {
			// Skip unusable entries rather than failing the whole set: a
			// provider may publish EC or encryption keys alongside RSA
			// signing keys.
			continue
		}
		keys[key.KID] = key
	}
	if len(keys) == 0 {
		return nil, errors.New("oidc: jwks contains no usable RS256 signing keys")
	}
	return keys, nil
}

// jwk is a single JSON Web Key (RFC 7517) as published in a JWKS document.
type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func (j jwk) rsaKey() (*Key, error) {
	switch {
	case j.Kty != "RSA":
		return nil, fmt.Errorf("oidc: unsupported kty %q", j.Kty)
	case j.Use != "" && j.Use != "sig":
		return nil, fmt.Errorf("oidc: unsupported use %q", j.Use)
	case j.Alg != "" && j.Alg != algRS256:
		return nil, fmt.Errorf("oidc: unsupported alg %q", j.Alg)
	case j.Kid == "":
		return nil, errors.New("oidc: jwk has no kid")
	case j.N == "" || j.E == "":
		return nil, errors.New("oidc: jwk missing n or e")
	}
	n, err := base64.RawURLEncoding.DecodeString(j.N)
	if err != nil {
		return nil, fmt.Errorf("oidc: decode jwk modulus: %w", err)
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(j.E)
	if err != nil {
		return nil, fmt.Errorf("oidc: decode jwk exponent: %w", err)
	}
	e := new(big.Int).SetBytes(eBytes)
	if !e.IsInt64() || e.Int64() < 1 || e.Int64() > int64(binary.MaxVarintLen32) {
		return nil, errors.New("oidc: jwk exponent out of range")
	}
	return &Key{
		KID:       j.Kid,
		Algorithm: algRS256,
		PublicKey: &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(e.Int64())},
	}, nil
}
