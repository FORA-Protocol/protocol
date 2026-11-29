package vectorio_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// The forbidigo rule in .golangci.yml refuses, in the Go SDK's tests and in vectorio.go,
// the identifiers through which a test could read a switch (ADR-002 rule 7). These tests
// read the rule with a YAML library and hold it to its plants: every forbid entry names
// one identifier, or one whole package, that a read planted in
// testdata/forbidigo-plants.json reads, and every planted read is named by an entry.
// What a finding reads is worked out from the planted source at the finding's line, so
// the fixture states it only once. scripts/gates/test_forbidigo_rule.py lints that
// planted module with the pinned golangci-lint and requires exactly its findings.

// golangciConfig is the part of .golangci.yml that holds the forbidigo rule.
type golangciConfig struct {
	Linters struct {
		Settings struct {
			Forbidigo struct {
				Forbid []map[string]string `yaml:"forbid"`
			} `yaml:"forbidigo"`
		} `yaml:"settings"`
	} `yaml:"linters"`
}

// plantsFile is testdata/forbidigo-plants.json: the planted module and the findings
// forbidigo must report on it, each named the way forbidigo reports it.
type plantsFile struct {
	Files    map[string]string `json:"files"`
	Findings []struct {
		Path     string `json:"path"`
		Line     int    `json:"line"`
		Reported string `json:"reported"`
	} `json:"findings"`
}

var (
	errKeys       = errors.New("want exactly the keys msg and pattern")
	errShape      = errors.New(`want the pattern ^pkg\.Name$ or ^pkg\..+$`)
	oneIdentifier = regexp.MustCompile(`^\^([a-z][a-z0-9]*)\\\.([A-Z][A-Za-z0-9]*)\$$`)
	wholePackage  = regexp.MustCompile(`^\^([a-z][a-z0-9]*)\\\.\.\+\$$`)
)

// identifier returns what a forbid entry names: "pkg.Name", or "pkg." for every
// identifier of a package. forbidigo matches the package's name, so pkg is a name, not
// an import path.
func identifier(entry map[string]string) (string, error) {
	if keys := slices.Sorted(maps.Keys(entry)); !slices.Equal(keys, []string{"msg", "pattern"}) {
		return "", fmt.Errorf("forbid entry has the keys %v: %w", keys, errKeys)
	}
	if m := oneIdentifier.FindStringSubmatch(entry["pattern"]); m != nil {
		return m[1] + "." + m[2], nil
	}
	if m := wholePackage.FindStringSubmatch(entry["pattern"]); m != nil {
		return m[1] + ".", nil
	}
	return "", fmt.Errorf("forbid pattern %q: %w", entry["pattern"], errShape)
}

// names reports whether the forbid entry entry, as identifier returns it, names ident.
func names(entry, ident string) bool {
	return ident == entry || (strings.HasSuffix(entry, ".") && strings.HasPrefix(ident, entry))
}

func forbidEntries(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", ".golangci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg golangciConfig
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	forbid := cfg.Linters.Settings.Forbidigo.Forbid
	if len(forbid) == 0 {
		t.Fatal(".golangci.yml has no forbidigo forbid entry")
	}
	out := make([]string, 0, len(forbid))
	for i, entry := range forbid {
		id, err := identifier(entry)
		if err != nil {
			t.Errorf("forbid entry %d: %v", i, err)
			continue
		}
		out = append(out, id)
	}
	return out
}

// packageNames maps each name file refers to an import by to the package's name.
func packageNames(file *ast.File) map[string]string {
	out := map[string]string{}
	for _, spec := range file.Imports {
		p, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		name := path.Base(p)
		if spec.Name != nil {
			name = spec.Name.Name
		}
		out[name] = path.Base(p)
	}
	return out
}

// readAt returns what the selector reported as `reported`, on line `line` of the Go
// source src, reads: the package's name (resolved through a renamed import) and the
// identifier, as "pkg.Name".
func readAt(src string, line int, reported string) (string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "plant.go", src, parser.SkipObjectResolution)
	if err != nil {
		return "", err
	}
	pkgs := packageNames(file)
	var found []string
	ast.Inspect(file, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok && fset.Position(sel.Pos()).Line == line {
			if read := selectorRead(fset, sel, pkgs, reported); read != "" {
				found = append(found, read)
			}
		}
		return true
	})
	if len(found) != 1 {
		return "", fmt.Errorf("line %d holds %d reads reported as %s, want 1", line, len(found), reported)
	}
	return found[0], nil
}

// selectorRead returns "pkg.Name" when sel is written as reported and selects from an
// imported package, and "" otherwise.
func selectorRead(fset *token.FileSet, sel *ast.SelectorExpr, pkgs map[string]string, reported string) string {
	x, ok := sel.X.(*ast.Ident)
	if !ok || pkgs[x.Name] == "" {
		return ""
	}
	var text strings.Builder
	if printer.Fprint(&text, fset, sel) != nil || text.String() != reported {
		return ""
	}
	return pkgs[x.Name] + "." + sel.Sel.Name
}

func plantedReads(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "forbidigo-plants.json"))
	if err != nil {
		t.Fatal(err)
	}
	var plants plantsFile
	if err := json.Unmarshal(raw, &plants); err != nil {
		t.Fatal(err)
	}
	if len(plants.Findings) == 0 {
		t.Fatal("testdata/forbidigo-plants.json plants no read")
	}
	out := make([]string, 0, len(plants.Findings))
	for _, f := range plants.Findings {
		read, err := readAt(plants.Files[f.Path], f.Line, f.Reported)
		if err != nil {
			t.Errorf("finding %s:%d: %v", f.Path, f.Line, err)
			continue
		}
		out = append(out, read)
	}
	return out
}

func TestEveryForbidEntryIsPlantedAndEveryPlantIsAnEntry(t *testing.T) {
	entries, reads := forbidEntries(t), plantedReads(t)
	for _, entry := range entries {
		if !slices.ContainsFunc(reads, func(read string) bool { return names(entry, read) }) {
			t.Errorf("no plant reads %s, which a forbid entry names", entry)
		}
	}
	for _, read := range reads {
		if !slices.ContainsFunc(entries, func(entry string) bool { return names(entry, read) }) {
			t.Errorf("the plant read %s is named by no forbid entry", read)
		}
	}
}

func TestAForbidEntryOfAnotherShapeIsRefused(t *testing.T) {
	for _, c := range []struct {
		entry map[string]string
		want  error
	}{
		{map[string]string{"pattern": `^(os|syscall)\.Environ$`, "msg": "m"}, errShape},
		{map[string]string{"pattern": `^os\.Get.*$`, "msg": "m"}, errShape},
		{map[string]string{"pattern": `os\.Getenv`, "msg": "m"}, errShape},
		{map[string]string{"pattern": `^math/rand\.Intn$`, "msg": "m"}, errShape},
		{map[string]string{"pattern": `^os\.Getenv$`, "msg": "m", "pkg": "^os$"}, errKeys},
		{map[string]string{"pkg": "^syscall$", "msg": "m"}, errKeys},
		{map[string]string{"Pattern": `^os\.Getenv$`, "msg": "m"}, errKeys},
	} {
		if id, err := identifier(c.entry); !errors.Is(err, c.want) {
			t.Errorf("identifier(%v) = %q, %v; want the error %v", c.entry, id, err, c.want)
		}
	}
}
