package oidc

import "errors"

// Sentinel errors returned by Validator.ParseAndValidate. They are
// distinguishable so callers (and tests) can map each to the right HTTP
// status/log reason, and they never carry the token or key material.
var (
	// ErrMissingToken means no token was supplied (empty string).
	ErrMissingToken = errors.New("oidc: missing bearer token")
	// ErrMalformed means the token is not three dot-separated base64url
	// segments, the header/claims do not parse, or the alg header is
	// missing or not RS256.
	ErrMalformed = errors.New("oidc: malformed token")
	// ErrInvalidSignature means the signature does not verify against any
	// cached key (including an unknown kid).
	ErrInvalidSignature = errors.New("oidc: invalid token signature")
	// ErrExpired means exp is in the past beyond the allowed clock skew.
	ErrExpired = errors.New("oidc: token expired")
	// ErrNotYetValid means nbf (or iat) is in the future beyond the allowed
	// clock skew.
	ErrNotYetValid = errors.New("oidc: token not yet valid")
	// ErrIssuerMismatch means iss does not match the configured issuer.
	ErrIssuerMismatch = errors.New("oidc: token issuer mismatch")
	// ErrAudienceMismatch means aud does not contain any configured
	// audience.
	ErrAudienceMismatch = errors.New("oidc: token audience mismatch")
	// ErrNotReady means the initial JWKS load has not succeeded yet, so no
	// key can be trusted.
	ErrNotReady = errors.New("oidc: jwks not yet loaded")
	// ErrNoKeyForKid means a refresh for the unknown kid did not produce a
	// usable key. It is a refinement of ErrInvalidSignature.
	ErrNoKeyForKid = errors.New("oidc: no signing key for token kid")
)
