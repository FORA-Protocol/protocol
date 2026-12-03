// Package guardscan is the walk the Go SDK's structural guards share
// (sdk/go/internal/envguard, sdk/go/internal/patchguard and
// sdk/go/internal/harnessboundary): which Go files a guard reads, and its exemption
// table, the paths it does not read, each with its reason. Walk applies the go tool's
// own ignore rule and the table, and fails when it finds no file or when an exemption
// matches no file, so the guards read one file set under one rule, as the Python and
// TypeScript guards share theirs (scan in sdk/python/tests/harness/paths.py and in
// sdk/ts/tests/harness/paths.ts).
package guardscan

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Root is sdk/go, relative to the directory of a guard package (sdk/go/internal/<guard>),
// which is where go test runs the guard.
const Root = "../.."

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

// unused returns an error naming each exemption that has covered no path, or nil.
func (t *Table) unused() error {
	var errs []error
	for i, e := range t.exemptions {
		if !t.used[i] {
			errs = append(errs, fmt.Errorf("the exemption %q matches no file; remove it", e.Pattern))
		}
	}
	return errors.Join(errs...)
}

// ignored reports whether the go tool ignores the file or directory name: testdata, or
// a name that starts with "." or "_". The root itself, ".", is never ignored.
func ignored(p, name string, dir bool) bool {
	return p != "." && ((dir && name == "testdata") || strings.HasPrefix(name, ".") ||
		strings.HasPrefix(name, "_"))
}

// Walk returns each directory under fsys that holds a Go file the guard reads, with the
// names of those files: every .go file the go tool would build or test, less the paths
// table covers. It fails when the walk fails, when no file is left (the guard would
// check nothing), and when an exemption of table matches no file.
func Walk(fsys fs.FS, table *Table) (map[string][]string, error) {
	dirs := map[string][]string{}
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case ignored(p, d.Name(), d.IsDir()):
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		case d.IsDir() || !strings.HasSuffix(p, ".go") || table.Covers(p):
			return nil
		}
		dirs[path.Dir(p)] = append(dirs[path.Dir(p)], d.Name())
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk the SDK: %w", err)
	}
	if len(dirs) == 0 {
		return nil, errors.New("no Go file to read; the guard would check nothing")
	}
	return dirs, table.unused()
}
