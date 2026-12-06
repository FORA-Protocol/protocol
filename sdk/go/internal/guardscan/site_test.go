package guardscan

import "testing"

// A Site flags both a missing library and a copy that came back, and passes source
// that composes the library.
func TestSiteViolations(t *testing.T) {
	site := Site{
		File:      "synthetic.go",
		Required:  []string{"helpers.SignRequest"},
		Forbidden: []string{"ed25519.Sign("},
	}
	bad := "package p\nfunc sign() { _ = ed25519.Sign(priv, base) }\n"
	if got := site.Violations(bad); len(got) != 2 {
		t.Errorf("violations of the reinvention = %q, want both", got)
	}
	good := "package p\nfunc sign() { _ = helpers.SignRequest(ctx, req, body, s, o) }\n"
	if got := site.Violations(good); len(got) != 0 {
		t.Errorf("violations of composed source = %q, want none", got)
	}
}
