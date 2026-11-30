// Package guardscan holds the exemption table the Go SDK's structural guards share
// (sdk/go/internal/envguard and sdk/go/internal/patchguard): the paths a guard does not
// read, each with its reason, and which of them covered a file in a run, so a guard
// fails on an exemption that matches no file.
package guardscan

import (
	"regexp"
	"slices"
)

// Exemption is one path a guard does not read, as a regular expression over the
// slash-separated path relative to the guard's root, and the reason.
type Exemption struct {
	Pattern *regexp.Regexp
	Reason  string
}

// Table is a guard's exemptions and which of them have covered a path.
type Table struct {
	exemptions []Exemption
	used       []bool
}

// New returns a table of exemptions, none of them used yet.
func New(exemptions ...Exemption) *Table {
	return &Table{exemptions: exemptions, used: make([]bool, len(exemptions))}
}

// Covers reports whether an exemption covers path, and records that it did.
func (t *Table) Covers(path string) bool {
	i := slices.IndexFunc(t.exemptions, func(e Exemption) bool { return e.Pattern.MatchString(path) })
	if i < 0 {
		return false
	}
	t.used[i] = true
	return true
}

// Unused returns the pattern of each exemption that has covered no path.
func (t *Table) Unused() []string {
	var out []string
	for i, e := range t.exemptions {
		if !t.used[i] {
			out = append(out, e.Pattern.String())
		}
	}
	return out
}
