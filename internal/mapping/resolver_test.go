package mapping

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/rafaelkallis/litellm-oidc/internal/testutil"
)

// parseClaims decodes the JWT payload of a minted token without touching
// signature verification (the resolver under test is downstream of
// verification in Wave 1). Keeps tests honest about real token payloads.
func parseClaims(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token %q: expected 3 JWS segments, got %d", token, len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	return claims
}

// mintAndParse mints a real RS256 JWT carrying extra claims and returns
// its decoded claim set, so table cases exercise actual token payloads.
func mintAndParse(t *testing.T, extra map[string]any) map[string]any {
	t.Helper()
	token := testutil.MustMintToken(testutil.TokenOptions{
		Key:     testutil.MustNewRSAKeyPair(),
		Subject: stringOr(extra["sub"]),
		Extra:   extra,
	})
	return parseClaims(t, token)
}

func stringOr(v any) string {
	s, _ := v.(string)
	return s
}

func headerOf(pairs ...string) http.Header {
	h := http.Header{}
	for i := 0; i+1 < len(pairs); i += 2 {
		h.Set(pairs[i], pairs[i+1])
	}
	return h
}

// baseOptions is the mapping config shared by the acceptance cases; each
// case overrides what it exercises.
func baseOptions() Options {
	return Options{
		DefaultClientID:  "unknown-client",
		DefaultOrgID:     "org-default",
		DefaultTeamID:    "team-default",
		ProjectHeader:    "x-project-id",
		DefaultProjectID: "proj-default",
	}
}

// TestTCMAP is the acceptance gate for tests.md section 3 (TC-MAP-01..09).
func TestTCMAP(t *testing.T) {
	type tc struct {
		name    string
		token   map[string]any // token Extra claims (nil = mint fresh sub-only token)
		headers []string       // request header pairs
		opts    func(Options) Options
		want    Result
		wantErr error
	}

	cases := []tc{
		{
			// TC-MAP-01: standard user & org extraction.
			name:  "TC-MAP-01 standard sub/org_id/email extraction",
			token: map[string]any{"sub": "user-123", "org_id": "org-acme", "email": "dev@acme.io"},
			want: Result{
				UserID: "user-123", OrgID: "org-acme", Email: "dev@acme.io",
				AuthSub: "user-123", TeamID: "team-default",
				ProjectID: "proj-default", ClientID: "unknown-client",
			},
		},
		{
			// TC-MAP-02: client id from azp / client_id / client, in
			// configured precedence order (three tokens).
			name:  "TC-MAP-02a client_id from azp claim",
			token: map[string]any{"sub": "u", "azp": "claude-code"},
			want:  Result{UserID: "u", AuthSub: "u", OrgID: "org-default", TeamID: "team-default", ProjectID: "proj-default", ClientID: "claude-code"},
		},
		{
			name:  "TC-MAP-02b client_id from client_id claim",
			token: map[string]any{"sub": "u", "client_id": "cli-tool"},
			want:  Result{UserID: "u", AuthSub: "u", OrgID: "org-default", TeamID: "team-default", ProjectID: "proj-default", ClientID: "cli-tool"},
		},
		{
			name:  "TC-MAP-02c client_id from client claim",
			token: map[string]any{"sub": "u", "client": "cursor"},
			want:  Result{UserID: "u", AuthSub: "u", OrgID: "org-default", TeamID: "team-default", ProjectID: "proj-default", ClientID: "cursor"},
		},
		{
			name:  "TC-MAP-02d precedence: azp wins over client and client_id",
			token: map[string]any{"sub": "u", "azp": "first", "client_id": "second", "client": "third"},
			want:  Result{UserID: "u", AuthSub: "u", OrgID: "org-default", TeamID: "team-default", ProjectID: "proj-default", ClientID: "first"},
		},
		{
			// TC-MAP-03: no client claims, no header -> default.
			name:  "TC-MAP-03 client fallback to default",
			token: map[string]any{"sub": "u"},
			want:  Result{UserID: "u", AuthSub: "u", OrgID: "org-default", TeamID: "team-default", ProjectID: "proj-default", ClientID: "unknown-client"},
		},
		{
			// TC-MAP-04: array team claim -> first entry, deterministic.
			name:  "TC-MAP-04 teams array picks first entry",
			token: map[string]any{"sub": "u", "teams": []any{"team-platform", "team-core"}},
			want:  Result{UserID: "u", AuthSub: "u", OrgID: "org-default", TeamID: "team-platform", ProjectID: "proj-default", ClientID: "unknown-client"},
		},
		{
			// TC-MAP-05: missing org and team -> configured defaults.
			name:  "TC-MAP-05 default org and team fallback",
			token: map[string]any{"sub": "u"},
			want:  Result{UserID: "u", AuthSub: "u", OrgID: "org-default", TeamID: "team-default", ProjectID: "proj-default", ClientID: "unknown-client"},
		},
		{
			// TC-MAP-06: project from header, allowed for the org.
			name:    "TC-MAP-06 project from x-project-id header allowed",
			token:   map[string]any{"sub": "u", "org_id": "org-acme"},
			headers: []string{"x-project-id", "proj-payments"},
			want:    Result{UserID: "u", AuthSub: "u", OrgID: "org-acme", TeamID: "team-default", ProjectID: "proj-payments", ClientID: "unknown-client"},
		},
		{
			// TC-MAP-07: missing project + policy "default".
			name:  "TC-MAP-07 missing project with default policy",
			token: map[string]any{"sub": "u"},
			opts:  func(o Options) Options { o.MissingProjectPolicy = PolicyDefault; return o },
			want:  Result{UserID: "u", AuthSub: "u", OrgID: "org-default", TeamID: "team-default", ProjectID: "proj-default", ClientID: "unknown-client"},
		},
		{
			// TC-MAP-08: missing project + policy "reject". The pure
			// resolver surfaces the typed error; Wave 2 turns it into a
			// 400 before anything is forwarded.
			name:    "TC-MAP-08 missing project with reject policy",
			token:   map[string]any{"sub": "u"},
			opts:    func(o Options) Options { o.MissingProjectPolicy = PolicyReject; return o },
			wantErr: ErrProjectMissing,
		},
		{
			// TC-MAP-09: allowlisted org-acme -> [proj-a], request proj-b.
			name:    "TC-MAP-09 disallowed project forbidden",
			token:   map[string]any{"sub": "u", "org_id": "org-acme"},
			headers: []string{"x-project-id", "proj-b"},
			opts: func(o Options) Options {
				o.AllowedProjectsByOrg = map[string][]string{"org-acme": {"proj-a"}}
				return o
			},
			wantErr: ErrProjectForbidden,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			claims := mintAndParse(t, c.token)
			opts := baseOptions()
			if c.opts != nil {
				opts = c.opts(opts)
			}
			got, err := Resolve(claims, headerOf(c.headers...), opts)

			if c.wantErr != nil {
				if !errors.Is(err, c.wantErr) {
					t.Fatalf("Resolve() error = %v, want %v", err, c.wantErr)
				}
				if got != (Result{}) {
					t.Fatalf("Resolve() = %+v on error, want zero Result (nothing forwarded)", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("Resolve() unexpected error: %v", err)
			}
			if got != c.want {
				t.Errorf("Resolve() =\n  got  %+v\n  want %+v", got, c.want)
			}
		})
	}
}

// TestResolveNestedClaimPath covers dotted claim paths minted into a real
// token: org under a nested object, client under two levels, and a nested
// array team claim.
func TestResolveNestedClaimPath(t *testing.T) {
	token := testutil.MustMintToken(testutil.TokenOptions{
		Key: testutil.MustNewRSAKeyPair(),
		Extra: map[string]any{
			"sub": "u-9",
			"organization": map[string]any{
				"id":   "org-nested",
				"team": []any{"team-a", "team-b"},
			},
			"realm_access": map[string]any{"client": "nested-client"},
		},
	})
	claims := parseClaims(t, token)

	got, err := Resolve(claims, headerOf("x-project-id", "proj-x"), Options{
		UserIDClaim:    "sub",
		OrgIDClaim:     "organization.id",
		TeamIDClaim:    "organization.team",
		ClientIDClaims: []string{"realm_access.client"},
		ProjectHeader:  "x-project-id",
	})
	if err != nil {
		t.Fatalf("Resolve() unexpected error: %v", err)
	}
	want := Result{
		UserID: "u-9", AuthSub: "u-9", OrgID: "org-nested",
		TeamID: "team-a", ClientID: "nested-client", ProjectID: "proj-x",
	}
	if got != want {
		t.Errorf("Resolve() =\n  got  %+v\n  want %+v", got, want)
	}
}

func TestResolveUserIDRequired(t *testing.T) {
	// Token with no usable user_id claim must fail with ErrUserIDMissing.
	claims := mintAndParse(t, map[string]any{"email": "x@y.z"})
	if _, err := Resolve(claims, nil, Options{}); !errors.Is(err, ErrUserIDMissing) {
		t.Fatalf("Resolve() error = %v, want ErrUserIDMissing", err)
	}
	// Non-string user_id claim (numeric sub) also fails, no coercion.
	claims = mintAndParse(t, map[string]any{"sub": float64(12345)})
	if _, err := Resolve(claims, nil, Options{}); !errors.Is(err, ErrUserIDMissing) {
		t.Fatalf("Resolve() numeric sub: error = %v, want ErrUserIDMissing", err)
	}
}

func TestResolveClientHeaderFallback(t *testing.T) {
	// Client header fallback only applies when configured and no claim hit.
	claims := mintAndParse(t, map[string]any{"sub": "u", "client": "from-claim"})
	got, err := Resolve(claims, headerOf("x-client-name", "from-header"), Options{
		ClientHeader: "x-client-name",
	})
	if err != nil {
		t.Fatalf("Resolve() unexpected error: %v", err)
	}
	if got.ClientID != "from-claim" {
		t.Errorf("claim must win over header fallback: got %q", got.ClientID)
	}

	// No claim -> header used.
	claims = mintAndParse(t, map[string]any{"sub": "u"})
	got, err = Resolve(claims, headerOf("x-client-name", "from-header"), Options{
		ClientHeader: "x-client-name",
	})
	if err != nil {
		t.Fatalf("Resolve() unexpected error: %v", err)
	}
	if got.ClientID != "from-header" {
		t.Errorf("header fallback: got %q, want %q", got.ClientID, "from-header")
	}
}

func TestResolveGroupsFallbackClaim(t *testing.T) {
	// No "teams" claim: the resolver also tries "groups".
	claims := mintAndParse(t, map[string]any{"sub": "u", "groups": []any{"grp-1", "grp-2"}})
	got, err := Resolve(claims, nil, Options{})
	if err != nil {
		t.Fatalf("Resolve() unexpected error: %v", err)
	}
	if got.TeamID != "grp-1" {
		t.Errorf("groups fallback: TeamID = %q, want %q", got.TeamID, "grp-1")
	}
}

func TestResolveScalarTeamClaim(t *testing.T) {
	claims := mintAndParse(t, map[string]any{"sub": "u", "teams": "team-solo"})
	got, err := Resolve(claims, nil, Options{})
	if err != nil {
		t.Fatalf("Resolve() unexpected error: %v", err)
	}
	if got.TeamID != "team-solo" {
		t.Errorf("scalar team claim: TeamID = %q, want %q", got.TeamID, "team-solo")
	}
}

func TestProjectAllowlistSemantics(t *testing.T) {
	claims := mintAndParse(t, map[string]any{"sub": "u", "org_id": "org-gov"})

	// Empty/nil allowlist map = all allowed.
	if _, err := Resolve(claims, headerOf("x-project-id", "anything"), baseOptions()); err != nil {
		t.Fatalf("nil allowlist should be unrestricted: %v", err)
	}

	// Org absent from the map = unrestricted.
	opts := baseOptions()
	opts.AllowedProjectsByOrg = map[string][]string{"org-other": {"proj-1"}}
	if _, err := Resolve(claims, headerOf("x-project-id", "anything"), opts); err != nil {
		t.Fatalf("ungoverned org should be unrestricted: %v", err)
	}

	// Empty allowed list for the org = nothing allowed.
	opts.AllowedProjectsByOrg = map[string][]string{"org-gov": {}}
	if _, err := Resolve(claims, headerOf("x-project-id", "proj-a"), opts); !errors.Is(err, ErrProjectForbidden) {
		t.Fatalf("empty allowlist entry: error = %v, want ErrProjectForbidden", err)
	}

	// Allowed project passes.
	opts.AllowedProjectsByOrg = map[string][]string{"org-gov": {"proj-a", "proj-b"}}
	if _, err := Resolve(claims, headerOf("x-project-id", "proj-b"), opts); err != nil {
		t.Fatalf("allowlisted project rejected: %v", err)
	}
}
