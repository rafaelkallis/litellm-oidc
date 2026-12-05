// Package mapping extracts identity claims from a validated JWT and
// resolves the LiteLLM tenant hierarchy (user, org, team, project, client)
// per FR-2 of the specification. It is pure and deterministic: no I/O, no
// clock, no network. The Wave-2 integrator feeds it verified claims plus
// the incoming request headers and the effective mapping configuration.
package mapping

import "strings"

// LookupClaim resolves a dotted claim path (e.g. "realm_access.roles")
// against the claim set. Each path segment indexes a nested map[string]any;
// when an intermediate value is an array, the segment indexes the array
// element instead. The empty path addresses the top-level claim set itself.
// The second return value is false when any segment is missing or when the
// traversal hits a non-indexable value.
func LookupClaim(claims map[string]any, path string) (any, bool) {
	if path == "" {
		return claims, claims != nil
	}
	var current any = claims
	for segment := range strings.SplitSeq(path, ".") {
		switch node := current.(type) {
		case map[string]any:
			v, ok := node[segment]
			if !ok {
				return nil, false
			}
			current = v
		case []any:
			i, ok := arrayIndex(segment)
			if !ok || i < 0 || i >= len(node) {
				return nil, false
			}
			current = node[i]
		default:
			return nil, false
		}
	}
	return current, true
}

// arrayIndex parses a path segment as a non-negative decimal array index.
func arrayIndex(segment string) (int, bool) {
	if segment == "" {
		return 0, false
	}
	n := 0
	for i := 0; i < len(segment); i++ {
		c := segment[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
		if n < 0 { // overflow guard
			return 0, false
		}
	}
	return n, true
}

// ClaimString resolves a dotted claim path to a single string value. A
// non-string leaf (or an array leaf) is not coerced: it counts as absent so
// downstream fallbacks apply. Empty strings count as absent too, so
// placeholder claims never shadow defaults.
func ClaimString(claims map[string]any, path string) (string, bool) {
	v, ok := LookupClaim(claims, path)
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	if !ok || s == "" {
		return "", false
	}
	return s, true
}

// ClaimStringSlice resolves a dotted claim path to a string slice. It
// accepts []string and []any whose elements are all strings. Anything else
// (including an empty array) counts as absent so fallbacks apply.
func ClaimStringSlice(claims map[string]any, path string) ([]string, bool) {
	v, ok := LookupClaim(claims, path)
	if !ok {
		return nil, false
	}
	switch arr := v.(type) {
	case []string:
		if len(arr) == 0 {
			return nil, false
		}
		return arr, true
	case []any:
		out := make([]string, 0, len(arr))
		for _, e := range arr {
			s, ok := e.(string)
			if !ok || s == "" {
				return nil, false
			}
			out = append(out, s)
		}
		if len(out) == 0 {
			return nil, false
		}
		return out, true
	default:
		return nil, false
	}
}
