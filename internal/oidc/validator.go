package oidc

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"
)

// Validator validates OIDC bearer JWTs (RS256) against the cached JWKS of
// the configured issuer.
type Validator struct {
	cache     *keyCache
	issuerURL string
	audiences []string
	clockSkew time.Duration
	clock     func() time.Time
}

// New creates a Validator and starts its JWKS cache (initial load plus
// background refresh). It returns immediately; readiness is reported by
// Ready(). Cancel ctx (or call Close) to stop the background refresh.
func New(ctx context.Context, o Options, logger *slog.Logger) *Validator {
	o.applyDefaults()
	fetcher := newJWKSFetcher(o)
	return &Validator{
		cache:     newKeyCache(ctx, fetcher, o, logger),
		issuerURL: strings.TrimRight(o.IssuerURL, "/"),
		audiences: o.Audiences,
		clockSkew: o.ClockSkew,
		clock:     o.Clock,
	}
}

// Ready reports whether the initial JWKS load has succeeded; use it for
// /readyz (TC-AUTH-12, TC-OBS-02).
func (v *Validator) Ready() bool { return v.cache.Ready() }

// Close stops the background JWKS refresh loop.
func (v *Validator) Close() { v.cache.Close() }

// Claims holds the parsed payload of a validated token. Raw keeps the full
// claim set for FR-2 extraction; the other fields cover the claims FR-1
// enforcement touches.
type Claims struct {
	// Subject is the sub claim (may be empty when the token omits it).
	Subject string
	// Issuer is the verified iss claim.
	Issuer string
	// Audience is the verified aud claim, normalized to a slice.
	Audience []string
	// ExpiresAt / NotBefore / IssuedAt are the parsed time claims; zero
	// when the token omits them.
	ExpiresAt time.Time
	NotBefore time.Time
	IssuedAt  time.Time
	// Raw is the full claim set. Do not mutate.
	Raw map[string]any
}

// ParseAndValidate parses a compact JWS bearer token and verifies it per
// specification.md FR-1: RS256 signature against the cached JWKS, iss/aud
// match, exp required and in the future, nbf respected. Returned errors are
// the sentinel errors of this package and never contain the token or key
// material.
func (v *Validator) ParseAndValidate(token string) (*Claims, error) {
	if token == "" {
		return nil, ErrMissingToken
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, ErrMalformed
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	headerJSON, err := decodeSegment(parts[0])
	if err != nil {
		return nil, ErrMalformed
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil || header.Alg == "" {
		return nil, ErrMalformed
	}
	if header.Alg != algRS256 {
		// Anything other than RS256 is rejected outright (alg-confusion
		// guard); even a well-formed HS256 token is malformed for us.
		return nil, ErrMalformed
	}

	var payload claimsPayload
	claimsJSON, err := decodeSegment(parts[1])
	if err != nil {
		return nil, ErrMalformed
	}
	if err := json.Unmarshal(claimsJSON, &payload); err != nil {
		return nil, ErrMalformed
	}
	if err := json.Unmarshal(claimsJSON, &payload.Raw); err != nil {
		return nil, ErrMalformed
	}

	if err := payload.validateTimeClaims(v); err != nil {
		return nil, err
	}
	if err := payload.validateIssuer(v); err != nil {
		return nil, err
	}
	if err := payload.validateAudience(v); err != nil {
		return nil, err
	}
	if err := v.verifySignature(token, parts[2], header.Kid); err != nil {
		return nil, err
	}

	return payload.toClaims(), nil
}

// claimsPayload is the JWT payload subset this package enforces.
type claimsPayload struct {
	Issuer    string `json:"iss"`
	Subject   string `json:"sub"`
	Audience  any    `json:"aud"`
	ExpiresAt *int64 `json:"exp"`
	NotBefore *int64 `json:"nbf"`
	IssuedAt  *int64 `json:"iat"`
	// Raw carries the complete claim set for FR-2 extraction.
	Raw map[string]any
}

func (p *claimsPayload) audienceValues() []string {
	switch a := p.Audience.(type) {
	case string:
		return []string{a}
	case []any:
		out := make([]string, 0, len(a))
		for _, v := range a {
			if s, ok := v.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func (p *claimsPayload) toClaims() *Claims {
	c := &Claims{
		Subject:  p.Subject,
		Issuer:   p.Issuer,
		Audience: p.audienceValues(),
		Raw:      p.Raw,
	}
	if p.ExpiresAt != nil {
		c.ExpiresAt = time.Unix(*p.ExpiresAt, 0).UTC()
	}
	if p.NotBefore != nil {
		c.NotBefore = time.Unix(*p.NotBefore, 0).UTC()
	}
	if p.IssuedAt != nil {
		c.IssuedAt = time.Unix(*p.IssuedAt, 0).UTC()
	}
	return c
}

func (p *claimsPayload) validateTimeClaims(v *Validator) error {
	now := v.clock()
	skew := v.clockSkew
	if p.ExpiresAt == nil {
		return ErrExpired // exp is required
	}
	if now.After(time.Unix(*p.ExpiresAt, 0).Add(skew)) {
		return ErrExpired
	}
	if p.NotBefore != nil && now.Add(skew).Before(time.Unix(*p.NotBefore, 0)) {
		return ErrNotYetValid
	}
	return nil
}

func (p *claimsPayload) validateIssuer(v *Validator) error {
	if v.issuerURL == "" {
		return nil
	}
	if p.Issuer != v.issuerURL {
		return ErrIssuerMismatch
	}
	return nil
}

func (p *claimsPayload) validateAudience(v *Validator) error {
	if len(v.audiences) == 0 {
		return nil
	}
	aud := p.audienceValues()
	for _, want := range v.audiences {
		for _, got := range aud {
			if got == want {
				return nil
			}
		}
	}
	return ErrAudienceMismatch
}

// verifySignature checks the JWS signature against the cached key for the
// token's kid, triggering an on-demand JWKS refresh (singleflight +
// cooldown guarded) when the kid is unknown OR when the kid is cached but
// the signature fails — the latter means the issuer re-provisioned or
// rotated its key while keeping the kid, so the cached copy is stale
// (reproduced by the e2e issuer stop/start flight: deterministic kid,
// regenerated key). Because the failed verification is itself the staleness
// evidence, that refresh may waive the minimum cooldown down to
// staleRetryThreshold; a refresh attempted even more recently still
// suppresses it (storm guard, TC-AUTH-11). Time-claim and signature
// failures on tokens whose kid is absent are the same invalid-signature
// outcome; an unknown kid that stays unknown after the refresh is too.
func (v *Validator) verifySignature(token, sigSegment, kid string) error {
	if !v.cache.Ready() {
		return ErrNotReady
	}
	key, ok := v.cache.lookup(kid)
	if !ok {
		// Unknown kid: no positive staleness evidence beyond the miss
		// itself, so the plain cooldown applies.
		if _, err := v.cache.refreshOnDemand(false); err != nil {
			return ErrInvalidSignature
		}
		key, ok = v.cache.lookup(kid)
		if !ok {
			return fmt.Errorf("%w: unknown kid", ErrInvalidSignature)
		}
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigSegment)
	if err != nil {
		return ErrMalformed
	}
	digest := sha256.Sum256([]byte(token[:len(token)-len(sigSegment)-1]))
	if err := rsa.VerifyPKCS1v15(key.PublicKey, crypto.SHA256, digest[:], sig); err != nil {
		// The kid is cached but the signature does not verify against it:
		// the cached key may be stale (issuer restarted with regenerated
		// key material under the same kid, or rotated keeping the kid).
		// The failed verification itself is the staleness evidence, so the
		// refresh may waive the cooldown down to staleRetryThreshold — this
		// closes the same-kid re-provision case where the outage is shorter
		// than the cooldown and the startup fetch armed it (otherwise
		// recovery would wait out minCooldown or a full refresh interval).
		// A refresh attempt made within staleRetryThreshold still suppresses
		// the retry, so the storm guard stays bounded (TC-AUTH-11). Retry
		// once against the fresh key set; if it still fails, the token is
		// simply invalid.
		if _, rerr := v.cache.refreshOnDemand(true); rerr != nil {
			return ErrInvalidSignature
		}
		fresh, ok := v.cache.lookup(kid)
		if !ok {
			return fmt.Errorf("%w: unknown kid", ErrInvalidSignature)
		}
		if err := rsa.VerifyPKCS1v15(fresh.PublicKey, crypto.SHA256, digest[:], sig); err != nil {
			return ErrInvalidSignature
		}
	}
	return nil
}

// decodeSegment decodes a base64url JWT segment (padding tolerated).
func decodeSegment(seg string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(seg, "="))
}
