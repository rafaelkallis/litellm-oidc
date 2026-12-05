package testutil

import (
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// TokenOptions configures a minted JWT. The zero value yields a valid,
// currently-active RS256 token signed with the given key, with iat/exp/nbf
// set around now and no iss/aud claims.
type TokenOptions struct {
	// Key signs the token. Required.
	Key *RSAKeyPair
	// KeyID overrides the kid header; defaults to Key.KID.
	KeyID string
	// Algorithm is the JOSE alg header; defaults to RS256. Set to e.g. "none"
	// or "HS256" to mint tokens that must be rejected by a strict verifier.
	Algorithm string

	// Issuer sets the iss claim. Empty omits the claim.
	Issuer string
	// Audience sets the aud claim; may contain multiple values.
	Audience []string
	// Subject sets the sub claim. Empty omits the claim.
	Subject string

	// ExpiresIn is the lifetime relative to the token's issue time. Default
	// 15m (i.e. exp = now + 15m). Negative values mint already-expired tokens.
	ExpiresIn time.Duration
	// NotBeforeIn is the nbf offset relative to issue time. Default 0
	// (active immediately). Positive values mint not-yet-valid tokens.
	NotBeforeIn time.Duration
	// IssuedAtOffset shifts the iat claim relative to now; useful for
	// backdating. Default 0.
	IssuedAtOffset time.Duration
	// Clock overrides "now" for all time claims. Nil means time.Now.
	Clock func() time.Time

	// Extra claims merged into the payload after the standard ones. Use this
	// for email, org_id, teams, azp, and other FR-2 claim-extraction inputs.
	// Standard claims set above are not overwritten unless Extra redefines
	// them explicitly.
	Extra map[string]any
}

// MintToken signs and serializes a JWT per opts, returning the compact
// JWS string.
func MintToken(opts TokenOptions) (string, error) {
	if opts.Key == nil {
		return "", fmt.Errorf("testutil: MintToken requires a key")
	}
	now := time.Now
	if opts.Clock != nil {
		now = opts.Clock
	}
	issuedAt := now().Add(opts.IssuedAtOffset)

	expiresIn := 15 * time.Minute
	if opts.ExpiresIn != 0 {
		expiresIn = opts.ExpiresIn
	}

	claims := map[string]any{
		"iat": issuedAt.Unix(),
		"exp": issuedAt.Add(expiresIn).Unix(),
		"nbf": issuedAt.Add(opts.NotBeforeIn).Unix(),
	}
	if opts.Issuer != "" {
		claims["iss"] = opts.Issuer
	}
	if len(opts.Audience) > 0 {
		if len(opts.Audience) == 1 {
			claims["aud"] = opts.Audience[0]
		} else {
			claims["aud"] = opts.Audience
		}
	}
	if opts.Subject != "" {
		claims["sub"] = opts.Subject
	}
	for k, v := range opts.Extra {
		claims[k] = v
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims(claims))
	token.Header["kid"] = opts.Key.KID
	if opts.KeyID != "" {
		token.Header["kid"] = opts.KeyID
	}
	alg := "RS256"
	if opts.Algorithm != "" {
		alg = opts.Algorithm
	}
	token.Header["alg"] = alg

	method := jwt.GetSigningMethod(alg)
	if method == nil {
		return "", fmt.Errorf("testutil: unknown signing alg %q", alg)
	}
	var signed any
	switch method.(type) {
	case *jwt.SigningMethodRSA:
		signed = opts.Key.PrivateKey
	case *jwt.SigningMethodHMAC:
		// HMAC "keys" for negative tests; any byte slice works.
		signed = []byte(opts.Key.KID)
	default:
		return "", fmt.Errorf("testutil: unsupported signing alg %q", alg)
	}
	return token.SignedString(signed)
}

// MustMintToken is MintToken but panics on error. Intended for tests only.
func MustMintToken(opts TokenOptions) string {
	s, err := MintToken(opts)
	if err != nil {
		panic(err)
	}
	return s
}

// Convenience builders for the failure modes FR-1 requires the service to
// reject. Each returns a token signed by opts.Key; when Key is nil a fresh
// random key is used (right for signature-failure tests). For claim-level
// tests (wrong issuer/audience) supply a key the verifier trusts, e.g.
// MockOIDCServer.SigningKey(), so rejection is attributable to the claim
// and not the signature.

// MintExpiredToken returns a token whose exp is in the past (5 minutes ago
// by default; use TokenOptions.ExpiresIn for finer control).
func MintExpiredToken(opts TokenOptions) (string, error) {
	key, err := defaultKey(opts.Key)
	if err != nil {
		return "", err
	}
	opts.Key = key
	opts.ExpiresIn = -5 * time.Minute
	return MintToken(opts)
}

// MintNotYetValidToken returns a token whose nbf is 5 minutes in the future.
func MintNotYetValidToken(opts TokenOptions) (string, error) {
	key, err := defaultKey(opts.Key)
	if err != nil {
		return "", err
	}
	opts.Key = key
	opts.NotBeforeIn = 5 * time.Minute
	return MintToken(opts)
}

// MintWrongIssuerToken returns a token with an iss claim that mismatches
// wantIssuer (the issuer the service under test expects).
func MintWrongIssuerToken(opts TokenOptions, wantIssuer string) (string, error) {
	opts.Issuer = "https://not-" + hostOf(wantIssuer) + "/wrong-issuer"
	return MintToken(opts)
}

// MintWrongAudienceToken returns a token whose aud mismatches wantAudience
// (the audience the service under test expects).
func MintWrongAudienceToken(opts TokenOptions, wantAudience string) (string, error) {
	opts.Audience = []string{"not-" + wantAudience}
	return MintToken(opts)
}

// MintWrongKeyToken returns a token signed by a fresh, unrelated key — its
// kid will not appear in the verifier's JWKS and its signature will not
// validate against any registered key.
func MintWrongKeyToken(opts TokenOptions) (string, error) {
	opts.Key = MustNewRSAKeyPair()
	return MintToken(opts)
}

// Must variants of the negative-token builders. Intended for tests only.

// MustMintExpiredToken is MintExpiredToken but panics on error.
func MustMintExpiredToken(opts TokenOptions) string {
	s, err := MintExpiredToken(opts)
	if err != nil {
		panic(err)
	}
	return s
}

// MustMintNotYetValidToken is MintNotYetValidToken but panics on error.
func MustMintNotYetValidToken(opts TokenOptions) string {
	s, err := MintNotYetValidToken(opts)
	if err != nil {
		panic(err)
	}
	return s
}

// MustMintWrongIssuerToken is MintWrongIssuerToken but panics on error.
func MustMintWrongIssuerToken(opts TokenOptions, wantIssuer string) string {
	s, err := MintWrongIssuerToken(opts, wantIssuer)
	if err != nil {
		panic(err)
	}
	return s
}

// MustMintWrongAudienceToken is MintWrongAudienceToken but panics on error.
func MustMintWrongAudienceToken(opts TokenOptions, wantAudience string) string {
	s, err := MintWrongAudienceToken(opts, wantAudience)
	if err != nil {
		panic(err)
	}
	return s
}

// MustMintWrongKeyToken is MintWrongKeyToken but panics on error.
func MustMintWrongKeyToken(opts TokenOptions) string {
	s, err := MintWrongKeyToken(opts)
	if err != nil {
		panic(err)
	}
	return s
}

// defaultKey returns the given key or, when nil, a fresh random keypair so
// negative-token builders work with zero setup.
func defaultKey(k *RSAKeyPair) (*RSAKeyPair, error) {
	if k != nil {
		return k, nil
	}
	return NewRSAKeyPair()
}

func hostOf(issuer string) string {
	// Best-effort: keep negative-test issuers readable without importing
	// net/url for a cosmetic string.
	for i := 0; i < len(issuer); i++ {
		if issuer[i] == '/' {
			return issuer[:i]
		}
	}
	return issuer
}
