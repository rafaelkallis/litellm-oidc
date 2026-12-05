package mapping

import "errors"

var (
	// ErrUserIDMissing reports that the configured user_id claim is absent
	// from the token. The Wave-2 integrator rejects the request with 401.
	ErrUserIDMissing = errors.New("mapping: user_id claim missing")

	// ErrProjectMissing reports that no project was supplied (neither the
	// configured project header nor a default) and the missing-project
	// policy is "reject". Wave 2 maps this to 400 Bad Request.
	ErrProjectMissing = errors.New("mapping: project missing")

	// ErrProjectForbidden reports that the supplied project is not on the
	// allowlist for the resolved org. Wave 2 maps this to 403 Forbidden.
	ErrProjectForbidden = errors.New("mapping: project not allowed for org")
)
