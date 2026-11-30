package guardscan

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

// The walk reads what the go tool reads: it skips testdata and every file or directory
// whose name starts with "." or "_", with everything under it, and every path the table
// covers.
func TestWalkReadsWhatTheGoToolReads(t *testing.T) {
	fsys := fstest.MapFS{
		"a.go":                 {},
		"a_test.go":            {},
		"notes.txt":            {},
		"_draft.go":            {},
		".hidden.go":           {},
		"p/b.go":               {},
		"p/testdata/c.go":      {},
		"p/_scratch/d.go":      {},
		"p/.cache/e.go":        {},
		"p/q/f.go":             {},
		"p/q/testdata.go":      {},
		"p/q/generated_vec.go": {},
	}
	table := New(Exemption{Pattern: regexp.MustCompile(`_vec\.go$`), Reason: "planted"})
	dirs, err := Walk(fsys, table)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{".": {"a.go", "a_test.go"}, "p": {"b.go"}, "p/q": {"f.go", "testdata.go"}}
	if !maps.EqualFunc(dirs, want, slices.Equal[[]string]) {
		t.Errorf("Walk read %q, want %q", dirs, want)
	}
}

// The walk fails on an exemption that matches no file, naming it, and on a tree that
// leaves it no file to read.
func TestWalkFailsOnAnUnusedExemptionAndOnNoFile(t *testing.T) {
	fsys := fstest.MapFS{"a.go": {}}
	_, err := Walk(fsys, New(Exemption{Pattern: regexp.MustCompile(`^gone\.go$`), Reason: "planted"}))
	if err == nil || !strings.Contains(err.Error(), `"^gone\\.go$"`) {
		t.Errorf("an unused exemption: err = %v, want one naming the exemption", err)
	}
	all := Exemption{Pattern: regexp.MustCompile(`\.go$`), Reason: "planted"}
	for _, c := range []struct {
		name       string
		fsys       fstest.MapFS
		exemptions []Exemption
	}{
		{"an empty tree", fstest.MapFS{}, nil},
		{"every file exempt", fstest.MapFS{"a.go": {}}, []Exemption{all}},
		{"only ignored files", fstest.MapFS{"testdata/a.go": {}, "_b.go": {}}, nil},
	} {
		if _, err := Walk(c.fsys, New(c.exemptions...)); err == nil || !strings.Contains(err.Error(), "check nothing") {
			t.Errorf("%s: err = %v, want the no-file failure", c.name, err)
		}
	}
}
