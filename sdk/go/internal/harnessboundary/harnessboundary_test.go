package harnessboundary_test

// ADR-003 rule 5 in Go, over every Go file under sdk/go that sdk/go/internal/guardscan
// walks, with no exemption, the file set the other structural guards read.
//
// Files of one package share one scope, so a test file is never imported: a file depends
// on a test file by naming something declared in it. The first test type-checks the files
// of every package, each package's together and under every build tag, and refuses a
// _test.go file that names a declaration of another _test.go file that declares a test.
// So what two files share lives in a _test.go file that declares no test, or in a
// harness package. Imports are stubbed: only names the package declares matter. An
// external test package (x_test) reaches a _test.go file of x only through the import of
// x, so those selectors are matched by name.
//
// The second test refuses an import of a harness package from a file that is neither a
// _test.go file nor part of a harness package.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/guardscan"
)

type stubImporter struct{}

func (stubImporter) Import(p string) (*types.Package, error) {
	pkg := types.NewPackage(p, path.Base(p))
	pkg.MarkComplete()
	return pkg, nil
}

// isTestName reports whether the go tool runs a function of this name as a test.
func isTestName(name string) bool {
	for _, prefix := range []string{"Test", "Benchmark", "Fuzz", "Example"} {
		rest, ok := strings.CutPrefix(name, prefix)
		if r, _ := utf8.DecodeRuneInString(rest); ok && (rest == "" || !unicode.IsLower(r)) {
			return true
		}
	}
	return false
}

// declaresTest reports whether f declares a function the go tool runs as a test.
func declaresTest(f *ast.File) bool {
	return slices.ContainsFunc(f.Decls, func(d ast.Decl) bool {
		fn, ok := d.(*ast.FuncDecl)
		return ok && fn.Recv == nil && isTestName(fn.Name.Name)
	})
}

// packages parses every Go file guardscan.Walk finds under fsys, the SDK's root, grouped
// by directory and package clause. A file is named by its path under root, the
// directory fsys reads.
func packages(t *testing.T, fset *token.FileSet, fsys fs.FS, root string) map[string][]*ast.File {
	t.Helper()
	dirs, err := guardscan.Walk(fsys, guardscan.New())
	if err != nil {
		t.Fatal(err)
	}
	groups := map[string][]*ast.File{}
	for dir, names := range dirs {
		for _, name := range names {
			src, err := fs.ReadFile(fsys, path.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			f, err := parser.ParseFile(fset, filepath.Join(root, dir, name), src, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			key := dir + " " + f.Name.Name
			groups[key] = append(groups[key], f)
		}
	}
	return groups
}

// testFiles names the _test.go files that declare a test.
func testFiles(fset *token.FileSet, groups map[string][]*ast.File) map[string]bool {
	tests := map[string]bool{}
	for _, files := range groups {
		for _, f := range files {
			if name := fset.File(f.Pos()).Name(); strings.HasSuffix(name, "_test.go") && declaresTest(f) {
				tests[name] = true
			}
		}
	}
	return tests
}

// crossings lists, in order, each name a _test.go file uses that another _test.go file
// of its package, one that declares a test, declares.
func crossings(fset *token.FileSet, groups map[string][]*ast.File, tests map[string]bool) []string {
	var found []string
	for key, files := range groups {
		info := &types.Info{Uses: map[*ast.Ident]types.Object{}}
		conf := types.Config{Importer: stubImporter{}, Error: func(error) {}}
		pkg, _ := conf.Check(key, fset, files, info)
		for id, obj := range info.Uses {
			user, owner := fset.File(id.Pos()).Name(), fset.File(obj.Pos())
			if obj.Pkg() != pkg || owner == nil || owner.Name() == user {
				continue
			}
			if strings.HasSuffix(user, "_test.go") && tests[owner.Name()] {
				found = append(found, crossing(fset, id, owner.Name()))
			}
		}
	}
	found = append(found, externalCrossings(fset, groups, tests)...)
	slices.Sort(found)
	return slices.Compact(found)
}

func crossing(fset *token.FileSet, id *ast.Ident, owner string) string {
	return fset.Position(id.Pos()).String() + ": " + id.Name + " is declared in " + owner
}

// externalCrossings lists each name an external test package reaches, through its import
// of the package under test, in a _test.go file of that package that declares a test.
func externalCrossings(fset *token.FileSet, groups map[string][]*ast.File, tests map[string]bool) []string {
	var found []string
	for key, files := range groups {
		dir, name, _ := strings.Cut(key, " ")
		under, external := strings.CutSuffix(name, "_test")
		if !external {
			continue
		}
		exported := declaredIn(fset, groups[dir+" "+under], tests)
		for _, f := range files {
			ast.Inspect(f, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if x, ok := sel.X.(*ast.Ident); ok && x.Name == under && exported[sel.Sel.Name] != "" {
					found = append(found, crossing(fset, sel.Sel, exported[sel.Sel.Name]))
				}
				return true
			})
		}
	}
	return found
}

// declaredIn maps each exported package-level name that a file of tests declares to
// that file.
func declaredIn(fset *token.FileSet, files []*ast.File, tests map[string]bool) map[string]string {
	out := map[string]string{}
	for _, f := range files {
		owner := fset.File(f.Pos()).Name()
		if !tests[owner] {
			continue
		}
		for _, name := range declaredNames(f) {
			if ast.IsExported(name) && !isTestName(name) {
				out[name] = owner
			}
		}
	}
	return out
}

// declaredNames lists the package-level names f declares.
func declaredNames(f *ast.File) []string {
	var names []string
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil {
				names = append(names, d.Name.Name)
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				names = append(names, specNames(spec)...)
			}
		}
	}
	return names
}

func specNames(spec ast.Spec) []string {
	var names []string
	switch s := spec.(type) {
	case *ast.TypeSpec:
		names = append(names, s.Name.Name)
	case *ast.ValueSpec:
		for _, id := range s.Names {
			names = append(names, id.Name)
		}
	}
	return names
}

// harnessPackages are the packages of test support that are not test files, as
// directories under sdk/go: only tests and each other import them.
func harnessPackages() []string {
	return []string{
		"internal/guardscan",
		"internal/harness",
		"internal/harness/stack",
		"internal/importclosure",
		"internal/vectorio",
	}
}

// strayImports lists each import of a harness package by a file that is neither a
// _test.go file nor in a harness package, and counts the imports of one it allows.
func strayImports(t *testing.T, fset *token.FileSet, groups map[string][]*ast.File) (found []string, allowed int) {
	t.Helper()
	for key, files := range groups {
		dir, _, _ := strings.Cut(key, " ")
		for _, f := range files {
			mayImport := strings.HasSuffix(fset.File(f.Pos()).Name(), "_test.go") ||
				slices.Contains(harnessPackages(), dir)
			for _, spec := range harnessImports(t, f) {
				if mayImport {
					allowed++
					continue
				}
				found = append(found, fset.Position(spec.Pos()).String()+": imports "+spec.Path.Value)
			}
		}
	}
	slices.Sort(found)
	return found, allowed
}

// harnessImports returns the imports of f that name a harness package.
func harnessImports(t *testing.T, f *ast.File) []*ast.ImportSpec {
	t.Helper()
	const module = "github.com/FORA-Protocol/protocol/sdk/go/"
	var out []*ast.ImportSpec
	for _, spec := range f.Imports {
		p, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			t.Fatal(err)
		}
		if rel, own := strings.CutPrefix(p, module); own && slices.Contains(harnessPackages(), rel) {
			out = append(out, spec)
		}
	}
	return out
}

func readSDK(t *testing.T) (*token.FileSet, map[string][]*ast.File) {
	t.Helper()
	fset := token.NewFileSet()
	return fset, packages(t, fset, os.DirFS(guardscan.Root), guardscan.Root)
}

func TestNoTestFileNamesADeclarationOfAnotherTestFileThatDeclaresTests(t *testing.T) {
	fset, groups := readSDK(t)
	tests := testFiles(fset, groups)
	// The scan must have read the tests: a wrong root would find no crossing.
	if self := filepath.Join(guardscan.Root, "internal", "harnessboundary", "harnessboundary_test.go"); !tests[self] {
		t.Fatalf("harnessboundary: %s is not among the test files read: %d read", self, len(tests))
	}
	for _, c := range crossings(fset, groups, tests) {
		t.Errorf("harnessboundary: a test file names a declaration of another test file: %s", c)
	}
}

func TestOnlyTestsAndHarnessPackagesImportAHarnessPackage(t *testing.T) {
	fset, groups := readSDK(t)
	for _, dir := range harnessPackages() {
		if !slices.ContainsFunc(slices.Collect(maps.Keys(groups)), func(key string) bool {
			return strings.HasPrefix(key, dir+" ")
		}) {
			t.Errorf("harnessboundary: the harness package %s holds no Go file; remove it from the list", dir)
		}
	}
	found, allowed := strayImports(t, fset, groups)
	// The scan must have seen the imports it judges.
	if allowed == 0 {
		t.Fatal("harnessboundary: no import of a harness package was read")
	}
	for _, f := range found {
		t.Errorf("harnessboundary: only tests and harness packages import the harness: %s", f)
	}
}
