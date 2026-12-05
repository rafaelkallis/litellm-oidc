package server

import "errors"

// Sentinel errors for bearer-token extraction. They exist so tests (and the
// auth-failure reason mapping) can distinguish the three extraction failure
// modes; all of them map to a 401 with WWW-Authenticate: Bearer.
var (
	errNoAuthHeader = errors.New("server: missing Authorization header")
	errBadScheme    = errors.New("server: Authorization scheme is not Bearer")
	errEmptyToken   = errors.New("server: empty bearer token")
)
