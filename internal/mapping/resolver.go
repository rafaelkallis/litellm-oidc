package mapping

import (
	"net/http"
	"strings"
)

// Options carries the effective mapping configuration. It is a plain struct
// (no dependency on internal/config) so the Wave-2 integrator wires config
// values in. The zero value yields the documented defaults.
type Options struct {
	// UserIDClaim is the dotted claim path carrying the user id. Defaults
	// to "sub". REQUIRED in the result: absence is an error.
	UserIDClaim string
	// EmailClaim is the dotted claim path carrying the user email.
	// Defaults to "email". Optional metadata only.
	EmailClaim string
	// ClientIDClaims lists client-id claim paths in precedence order.
	// Defaults to ["azp", "client_id", "client"].
	ClientIDClaims []string
	// ClientHeader is the optional request header consulted when no
	// client-id claim is present. Empty disables the fallback.
	ClientHeader string
	// DefaultClientID is used when no claim and no header yielded a client
	// id. Empty leaves ClientID empty.
	DefaultClientID string
	// OrgIDClaim is the dotted claim path carrying the org id. Defaults to
	// "org_id".
	OrgIDClaim string
	// DefaultOrgID is used when the org claim is absent.
	DefaultOrgID string
	// TeamIDClaim is the dotted claim path carrying the team. It may hold a
	// scalar string or an array of strings. Defaults to "teams"; the
	// resolver also tries "groups" as a secondary path for convenience.
	// DefaultTeamID is used when the team claim is absent.
	TeamIDClaim   string
	DefaultTeamID string
	// ProjectHeader is the request header carrying the project id
	// (e.g. "x-project-id"). Empty disables project resolution from the
	// request; DefaultProjectID then applies per the missing policy.
	ProjectHeader string
	// DefaultProjectID is used when the project header is absent and
	// MissingProjectPolicy is "default".
	DefaultProjectID string
	// MissingProjectPolicy is "default" (use DefaultProjectID when the
	// project header is absent) or "reject" (return ErrProjectMissing).
	// Any other value is treated as "default".
	MissingProjectPolicy string
	// AllowedProjectsByOrg maps org id -> allowed project ids. A missing,
	// empty, or nil map (or a missing entry) means every project is
	// allowed for that org.
	AllowedProjectsByOrg map[string][]string
}

// Result is the resolved tenant hierarchy for one request. AuthSub and
// Email duplicate UserID/Email under their raw claim names for metadata
// injection (FR-3) where the original claim key matters.
type Result struct {
	UserID    string
	OrgID     string
	TeamID    string
	ProjectID string
	ClientID  string
	// AuthSub is the raw sub claim value (or whatever UserIDClaim
	// resolved to), intended for x-litellm-spend-logs-metadata.
	AuthSub string
	// Email is the resolved email, empty when absent. Metadata only.
	Email string
}

const (
	// PolicyDefault applies Options.DefaultProjectID when the project is
	// missing.
	PolicyDefault = "default"
	// PolicyReject fails resolution with ErrProjectMissing when the
	// project is missing.
	PolicyReject = "reject"
)

// defaults applied on top of the zero Options.
const (
	defaultUserIDClaim   = "sub"
	defaultEmailClaim    = "email"
	defaultOrgIDClaim    = "org_id"
	defaultTeamIDClaim   = "teams"
	defaultClientHeader  = "x-client-name"
	defaultProjectHeader = "x-project-id"
)

// Resolve maps validated JWT claims plus request headers to a Result.
// It is pure: headers are only read, never written; nothing escapes the
// call. claims may be nil (everything falls back or errors).
func Resolve(claims map[string]any, header http.Header, opts Options) (Result, error) {
	var res Result

	// user_id: required.
	userClaim := opts.UserIDClaim
	if userClaim == "" {
		userClaim = defaultUserIDClaim
	}
	userID, ok := ClaimString(claims, userClaim)
	if !ok {
		return Result{}, ErrUserIDMissing
	}
	res.UserID = userID
	res.AuthSub = userID

	// email: optional metadata.
	emailClaim := opts.EmailClaim
	if emailClaim == "" {
		emailClaim = defaultEmailClaim
	}
	res.Email, _ = ClaimString(claims, emailClaim)

	// client_id: claim precedence, then optional header fallback, then
	// configured default.
	clientClaims := opts.ClientIDClaims
	if clientClaims == nil {
		clientClaims = []string{"azp", "client_id", "client"}
	}
	for _, path := range clientClaims {
		if v, ok := ClaimString(claims, path); ok {
			res.ClientID = v
			break
		}
	}
	if res.ClientID == "" && opts.ClientHeader != "" && header != nil {
		if v := strings.TrimSpace(header.Get(opts.ClientHeader)); v != "" {
			res.ClientID = v
		}
	}
	if res.ClientID == "" {
		res.ClientID = opts.DefaultClientID
	}

	// org_id: claim or default.
	orgClaim := opts.OrgIDClaim
	if orgClaim == "" {
		orgClaim = defaultOrgIDClaim
	}
	res.OrgID, _ = ClaimString(claims, orgClaim)
	if res.OrgID == "" {
		res.OrgID = opts.DefaultOrgID
	}

	// team_id: array claim (first entry wins) or scalar, else default.
	res.TeamID = resolveTeam(claims, opts)

	// project_id: header, then allowlist, then missing-project policy.
	project, err := resolveProject(header, res.OrgID, opts)
	if err != nil {
		return Result{}, err
	}
	res.ProjectID = project

	return res, nil
}

// resolveTeam extracts the team id. For array-valued claims the rule is
// deterministic: the FIRST element is chosen (arrays from tokens are
// honored in token order; no sorting, no preference beyond position).
// Non-string arrays count as absent. When TeamIDClaim is empty the
// resolver tries "teams" then "groups".
func resolveTeam(claims map[string]any, opts Options) string {
	paths := []string{opts.TeamIDClaim}
	if opts.TeamIDClaim == "" {
		paths = []string{defaultTeamIDClaim, "groups"}
	}
	for _, path := range paths {
		if s, ok := ClaimString(claims, path); ok {
			return s
		}
		if arr, ok := ClaimStringSlice(claims, path); ok {
			return arr[0]
		}
	}
	return opts.DefaultTeamID
}

// resolveProject applies the project header, the per-org allowlist, and
// the missing-project policy.
func resolveProject(header http.Header, orgID string, opts Options) (string, error) {
	project := ""
	if opts.ProjectHeader != "" && header != nil {
		project = strings.TrimSpace(header.Get(opts.ProjectHeader))
	}

	if project != "" && !projectAllowed(orgID, project, opts.AllowedProjectsByOrg) {
		return "", ErrProjectForbidden
	}
	if project != "" {
		return project, nil
	}

	// Project missing (no header, or header disabled).
	if opts.MissingProjectPolicy == PolicyReject {
		return "", ErrProjectMissing
	}
	return opts.DefaultProjectID, nil
}

// projectAllowed reports whether project may be used with orgID. A nil or
// empty allowlist map — or an entry absent for this org — means
// unrestricted. An empty allowed list for a present entry means nothing is
// allowed.
func projectAllowed(orgID, project string, allowed map[string][]string) bool {
	if len(allowed) == 0 {
		return true
	}
	list, ok := allowed[orgID]
	if !ok {
		// Entry absent (org not governed) = unrestricted.
		return true
	}
	for _, p := range list {
		if p == project {
			return true
		}
	}
	// Empty entry = explicitly nothing allowed; otherwise not a member.
	return false
}
