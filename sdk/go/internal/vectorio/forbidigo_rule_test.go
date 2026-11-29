package vectorio_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/printer"
	"go/token"
	"go/types"
	"maps"
	"os"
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
	Findings []finding         `json:"findings"`
}

// finding is one finding forbidigo must report on the planted module.
type finding struct {
	Path     string `json:"path"`
	Line     int    `json:"line"`
	Reported string `json:"reported"`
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
		if slices.Contains(out, id) {
			t.Errorf("forbid entry %d names %s again: one entry per identifier", i, id)
		}
		out = append(out, id)
	}
	return out
}

// plant is one planted Go file, parsed and type-checked the way forbidigo sees it with
// analyze-types, so a read's package name comes from the package itself.
type plant struct {
	fset *token.FileSet
	file *ast.File
	info *types.Info
}

// checkPlant parses and type-checks src with the standard library's importer. It
// refuses a planted import that importer cannot load, anything outside the standard
// library, so no fixture package can stand in for one under another name.
func checkPlant(src string) (plant, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "plant.go", src, parser.SkipObjectResolution)
	if err != nil {
		return plant{}, err
	}
	imp := importer.Default()
	for _, spec := range file.Imports {
		p, err := strconv.Unquote(spec.Path.Value)
		if err == nil {
			_, err = imp.Import(p)
		}
		if err != nil {
			return plant{}, fmt.Errorf("planted import %s is not a standard-library package: %w", spec.Path.Value, err)
		}
	}
	info := &types.Info{
		Uses:       map[*ast.Ident]types.Object{},
		Selections: map[*ast.SelectorExpr]*types.Selection{},
	}
	// A planted file is checked alone, so a name another file of its package declares
	// is an error here; it does not keep the selectors of this file from resolving.
	conf := types.Config{Importer: imp, Error: func(error) {}}
	_, _ = conf.Check("plant", fset, []*ast.File{file}, info)
	return plant{fset, file, info}, nil
}

// read returns what sel reads, the way forbidigo names it: "pkg.Name" for an
// identifier of an imported package, "pkg.Type.Method" for a method, and "" otherwise.
func (p plant) read(sel *ast.SelectorExpr) string {
	if x, ok := sel.X.(*ast.Ident); ok {
		if pkg, ok := p.info.Uses[x].(*types.PkgName); ok {
			return pkg.Imported().Name() + "." + sel.Sel.Name
		}
	}
	s := p.info.Selections[sel]
	if s == nil {
		return ""
	}
	recv := s.Recv()
	if ptr, ok := recv.(*types.Pointer); ok {
		recv = ptr.Elem()
	}
	if named, ok := types.Unalias(recv).(*types.Named); ok && named.Obj().Pkg() != nil {
		return named.Obj().Pkg().Name() + "." + named.Obj().Name() + "." + sel.Sel.Name
	}
	return ""
}

// reads returns what every selector on line (any line when line is 0) reads, keeping
// only those written as reported when reported is not empty.
func (p plant) reads(line int, reported string) []string {
	var out []string
	ast.Inspect(p.file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok || (line != 0 && p.fset.Position(sel.Pos()).Line != line) {
			return true
		}
		var text strings.Builder
		if reported != "" && (printer.Fprint(&text, p.fset, sel) != nil || text.String() != reported) {
			return true
		}
		if read := p.read(sel); read != "" {
			out = append(out, read)
		}
		return true
	})
	return out
}

func loadPlants(t *testing.T) plantsFile {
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
	return plants
}

func checkedPlant(t *testing.T, plants plantsFile, path string) (plant, bool) {
	t.Helper()
	src, ok := plants.Files[path]
	if !ok {
		t.Errorf("a finding names %s, which the fixture does not plant", path)
		return plant{}, false
	}
	p, err := checkPlant(src)
	if err != nil {
		t.Errorf("%s: %v", path, err)
		return plant{}, false
	}
	return p, true
}

func plantedReads(t *testing.T, plants plantsFile) []string {
	t.Helper()
	out := make([]string, 0, len(plants.Findings))
	for _, f := range plants.Findings {
		p, ok := checkedPlant(t, plants, f.Path)
		if !ok {
			continue
		}
		reads := p.reads(f.Line, f.Reported)
		if len(reads) != 1 {
			t.Errorf("finding %s:%d: the line holds %d reads written %s, want 1", f.Path, f.Line, len(reads), f.Reported)
			continue
		}
		out = append(out, reads[0])
	}
	return out
}

func TestEveryForbidEntryIsPlantedAndEveryPlantIsAnEntry(t *testing.T) {
	entries, reads := forbidEntries(t), plantedReads(t, loadPlants(t))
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

// A planted file with no finding is where the rule must not apply; it still has to
// hold a read the rule forbids elsewhere, or it proves nothing.
func TestEveryPlantedFileWithoutAFindingHoldsAForbiddenRead(t *testing.T) {
	entries, plants := forbidEntries(t), loadPlants(t)
	for path := range plants.Files {
		if !strings.HasSuffix(path, ".go") ||
			slices.ContainsFunc(plants.Findings, func(f finding) bool { return f.Path == path }) {
			continue
		}
		p, ok := checkedPlant(t, plants, path)
		if ok && !slices.ContainsFunc(p.reads(0, ""), func(read string) bool {
			return slices.ContainsFunc(entries, func(entry string) bool { return names(entry, read) })
		}) {
			t.Errorf("%s has no finding and holds no read a forbid entry names", path)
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
