// Command goapi compares the public API of the Go module in the current directory
// with the same module in another directory, the last release, and prints each
// incompatible change as one JSON line. scripts/gates/api_diff.py runs it for the
// Go API gate (scripts/gates/gate-api-go.sh).
//
// The comparison is golang.org/x/exp/apidiff's, called as a library on the packages
// golang.org/x/tools/go/packages loads, so each change arrives as apidiff states it:
// a message about an object, marked compatible or not. Only the incompatible ones
// are printed. goapi pairs the packages of the two sides itself, by directory, and
// calls apidiff.Changes on each pair, so that each finding names its package:
// apidiff.ModuleChanges returns one list for the whole module. A package the release
// has and the tree does not is reported as removed.
// Three kinds of package are not compared: an internal one and a main one, which
// no other module can import, and a directory passed with -skip, which the gate
// uses for the generated packages, whose wire `buf breaking` holds.
//
// The release version is checked against the module path as the go command reads
// a module's major version: v2 and above need the /vN suffix, and v0 and v1 none
// (golang.org/x/mod/module.CheckPathMajor).
//
// A constant whose string value changed is printed with its symbol and both
// values, so the gate can tell a version constant's new value (api_rules.kept).
//
// Usage:  goapi -version X.Y.Z [-base DIR] [-skip DIR]...
//
//	-version  the release version in the tree's release manifest
//	-base     the module of the last release; without it nothing is compared
//	-skip     a package directory, relative to the module root, not to compare
//
// Exit: 0 when nothing is printed, 1 when a change is, 2 when the packages cannot
// be loaded or the arguments are wrong.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"

	"golang.org/x/mod/module"
)

// A row is one finding: the package directory, or go.mod for the module path; the
// kind of finding; apidiff's message; and, for a changed string constant, its
// symbol and its old and new value.
type row struct {
	Path    string     `json:"path"`
	Rule    string     `json:"rule"`
	Message string     `json:"message"`
	Symbol  string     `json:"symbol,omitempty"`
	Values  *[2]string `json:"values,omitempty"`
}

type skips []string

func (s *skips) String() string { return strings.Join(*s, ",") }

func (s *skips) Set(dir string) error {
	*s = append(*s, dir)
	return nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("goapi", flag.ContinueOnError)
	flags.SetOutput(stderr)
	version := flags.String("version", "", "the release version in the tree's release manifest")
	base := flags.String("base", "", "the module of the last release")
	var skip skips
	flags.Var(&skip, "skip", "a package directory not to compare")
	if err := flags.Parse(args); err != nil || *version == "" || flags.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "usage: goapi -version X.Y.Z [-base DIR] [-skip DIR]...")
		return 2
	}
	rows, err := compare(*version, *base, skip)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "goapi: %v\n", err)
		return 2
	}
	enc := json.NewEncoder(stdout)
	for _, r := range rows {
		if err := enc.Encode(r); err != nil {
			_, _ = fmt.Fprintf(stderr, "goapi: %v\n", err)
			return 2
		}
	}
	if len(rows) > 0 {
		return 1
	}
	return 0
}

// compare returns the module-path finding of the tree, if any, and each
// incompatible change from the module in base to the tree's.
func compare(version, base string, skip []string) ([]row, error) {
	tree, err := load(".", skip)
	if err != nil {
		return nil, err
	}
	var rows []row
	_, pathMajor, _ := module.SplitPathVersion(tree.path)
	if err := module.CheckPathMajor("v"+version, pathMajor); err != nil {
		rows = append(rows, row{Path: "go.mod", Rule: "module-path", Message: err.Error()})
	}
	if base == "" {
		return rows, nil
	}
	release, err := load(base, skip)
	if err != nil {
		return nil, err
	}
	return append(rows, changes(release, tree)...), nil
}

// changes returns each incompatible change from the packages of old to those of new,
// in the order of their directories.
func changes(old, new *loaded) []row {
	var rows []row
	for _, dir := range slices.Sorted(maps.Keys(old.packages)) {
		np, ok := new.packages[dir]
		if !ok {
			rows = append(rows, row{Path: dir, Rule: "incompatible", Message: "package removed"})
			continue
		}
		rows = append(rows, packageChanges(dir, old.packages[dir], np)...)
	}
	return rows
}
