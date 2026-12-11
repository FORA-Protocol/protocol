package helpers_test

import (
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// TestTermCovered pins the profile 1.1 term rule on the scopes one entitlement
// grants: a term with no scopes is public, and a gated term is covered when one
// grant covers any one of its scopes. The single-scope rule each grant is
// matched under is ScopeCovers, which scope-match-vectors.json pins; the rows
// here check how TermCovered combines grants and term scopes.
func TestTermCovered(t *testing.T) {
	for _, c := range []struct {
		grants, term []string
		want         bool
		why          string
	}{
		{nil, nil, true, "a term with no scopes is public"},
		{[]string{"news:basic"}, nil, true, "a grant changes nothing for a public term"},
		{nil, []string{"news:premium"}, false, "no grant covers a gated term"},
		{[]string{""}, []string{"news:premium"}, false, "an empty grant covers nothing"},
		{[]string{"news:premium"}, []string{"news:premium"}, true, "the grant covers the term's one scope"},
		{[]string{"news:basic"}, []string{"news:basic", "news:premium"}, true, "the first of two tiers unlocks"},
		{[]string{"news:premium"}, []string{"news:basic", "news:premium"}, true, "the second of two tiers unlocks"},
		{[]string{"news:*"}, []string{"news:basic", "news:premium"}, true, "a wildcard covers both tiers"},
		{[]string{"news:basic", "music:*"}, []string{"news:premium"}, false, "no grant covers news:premium"},
		{[]string{"music:*", "news:*"}, []string{"news:eu:de"}, true, "a later grant covers it"},
		{[]string{"news:eu:de"}, []string{"news:eu"}, false, "each grant is matched under ScopeCovers"},
	} {
		if got := helpers.TermCovered(c.grants, c.term); got != c.want {
			t.Errorf("TermCovered(%q, %q) = %v, want %v: %s", c.grants, c.term, got, c.want, c.why)
		}
	}
}
