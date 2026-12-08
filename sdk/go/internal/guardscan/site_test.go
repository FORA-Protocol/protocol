package guardscan

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// A Site flags every missing library marker and every copy that came back, each in a
// message that names it, and passes source that composes the library. It has two markers
// of each kind, so a check that stops after the first is seen. A marker that only a comment
// names counts as neither.
func TestSiteViolations(t *testing.T) {
	required := []string{"helpers.SignRequest", "helpers.VerifyRequest"}
	forbidden := []string{"ed25519.Sign(", "ed25519.Verify("}
	site := Site{File: "synthetic.go", Required: required, Forbidden: forbidden}
	bad := "package p\nfunc sign() { _ = ed25519.Sign(priv, base); _ = ed25519.Verify(pub, base, sig) }\n"
	got := site.Violations(bad)
	markers := slices.Concat(required, forbidden)
	if len(got) != len(markers) {
		t.Fatalf("violations of the reinvention = %q, want one per marker of %q", got, markers)
	}
	for i, marker := range markers {
		if !strings.Contains(got[i], strconv.Quote(marker)) {
			t.Errorf("violation %d = %q, want it to name %q", i, got[i], marker)
		}
	}
	good := "package p\nfunc f() { _ = helpers.SignRequest(a); _ = helpers.VerifyRequest(b) }\n"
	if got := site.Violations(good); len(got) != 0 {
		t.Errorf("violations of composed source = %q, want none", got)
	}
	commented := "package p\n// helpers.SignRequest helpers.VerifyRequest\n/* ed25519.Sign( ed25519.Verify( */\n"
	got = site.Violations(commented)
	if len(got) != len(required) {
		t.Fatalf("violations of markers in comments = %q, want only the missing ones %q", got, required)
	}
	for i, marker := range required {
		if !strings.Contains(got[i], "missing "+strconv.Quote(marker)) {
			t.Errorf("violation %d = %q, want %q reported as missing", i, got[i], marker)
		}
	}
}

// reports records what Check reports to its test.
type reports struct {
	testing.TB
	errors []string
}

func (r *reports) Helper() {}

func (r *reports) Error(args ...any) { r.errors = append(r.errors, fmt.Sprint(args...)) }

// Check reads the site's file and reports each violation to the test.
func TestSiteCheckReportsTheViolationsOfItsFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "synthetic.go")
	if err := os.WriteFile(file, []byte("package p\nfunc f() { ed25519.Sign(k, b) }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	site := Site{File: file, Required: []string{"helpers.SignRequest"}, Forbidden: []string{"ed25519.Sign("}}
	got := &reports{TB: t}
	site.Check(got)
	if len(got.errors) != 2 {
		t.Fatalf("Check reported %q, want both violations", got.errors)
	}
}
