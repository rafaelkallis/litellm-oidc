package mapping

import "testing"

func TestLookupClaim(t *testing.T) {
	claims := map[string]any{
		"sub":   "u-1",
		"empty": "",
		"deep": map[string]any{
			"list":  []any{"a", map[string]any{"inner": "b"}},
			"zero":  0,
			"block": map[string]any{},
		},
	}
	cases := []struct {
		name  string
		path  string
		want  any
		found bool
	}{
		{"top-level scalar", "sub", "u-1", true},
		{"missing top-level", "nope", nil, false},
		{"empty string claim is found", "empty", "", true},
		{"nested object", "deep.block", nil, true}, // value uncomparable; foundness only
		{"missing nested key", "deep.nope", nil, false},
		{"nested array index", "deep.list.0", "a", true},
		{"nested array map index", "deep.list.1.inner", "b", true},
		{"array index out of range", "deep.list.5", nil, false},
		{"array index not numeric", "deep.list.x", nil, false},
		{"traverse through scalar", "sub.x", nil, false},
		{"missing array key", "deep.nope.0", nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := LookupClaim(claims, c.path)
			if ok != c.found {
				t.Fatalf("LookupClaim(%q) ok = %v, want %v", c.path, ok, c.found)
			}
			if ok && c.want != nil && got != c.want {
				t.Errorf("LookupClaim(%q) = %v, want %v", c.path, got, c.want)
			}
		})
	}

	// Nil claim set: only the empty path reports (false), others miss.
	if _, ok := LookupClaim(nil, ""); ok {
		t.Error("LookupClaim(nil, \"\") should not be found")
	}
	if _, ok := LookupClaim(nil, "sub"); ok {
		t.Error("LookupClaim(nil, \"sub\") should not be found")
	}
}

func TestClaimString(t *testing.T) {
	claims := map[string]any{
		"s":     "yes",
		"empty": "",
		"num":   1.5,
		"arr":   []any{"x"},
	}
	cases := []struct {
		path  string
		want  string
		found bool
	}{
		{"s", "yes", true},
		{"empty", "", false}, // empty string treated as absent
		{"num", "", false},   // no coercion
		{"arr", "", false},   // array leaf is not a string
		{"missing", "", false},
	}
	for _, c := range cases {
		got, ok := ClaimString(claims, c.path)
		if ok != c.found || got != c.want {
			t.Errorf("ClaimString(%q) = (%q, %v), want (%q, %v)", c.path, got, ok, c.want, c.found)
		}
	}
}

func TestClaimStringSlice(t *testing.T) {
	claims := map[string]any{
		"strs":   []any{"a", "b"},
		"typed":  []string{"x"},
		"empty":  []any{},
		"mixed":  []any{"a", 2},
		"scalar": "solo",
	}
	cases := []struct {
		path  string
		want  []string
		found bool
	}{
		{"strs", []string{"a", "b"}, true},
		{"typed", []string{"x"}, true},
		{"empty", nil, false},
		{"mixed", nil, false},
		{"scalar", nil, false},
		{"missing", nil, false},
	}
	for _, c := range cases {
		got, ok := ClaimStringSlice(claims, c.path)
		if ok != c.found {
			t.Errorf("ClaimStringSlice(%q) ok = %v, want %v", c.path, ok, c.found)
			continue
		}
		if ok && len(got) != len(c.want) {
			t.Errorf("ClaimStringSlice(%q) = %v, want %v", c.path, got, c.want)
		}
	}
}

func TestResolveIsDeterministic(t *testing.T) {
	claims := map[string]any{"sub": "u", "teams": []any{"t1", "t2"}, "org_id": "o"}
	opts := baseOptions()
	first, err := Resolve(claims, headerOf("x-project-id", "p"), opts)
	if err != nil {
		t.Fatalf("Resolve() unexpected error: %v", err)
	}
	for range 50 {
		got, err := Resolve(claims, headerOf("x-project-id", "p"), opts)
		if err != nil {
			t.Fatalf("Resolve() unexpected error: %v", err)
		}
		if got != first {
			t.Fatalf("Resolve() not deterministic: %+v vs %+v", got, first)
		}
	}
	// Inputs untouched: pure resolver does not mutate claims or headers.
	if claims["org_id"] != "o" || len(claims["teams"].([]any)) != 2 {
		t.Error("Resolve() mutated the claims map")
	}
}
