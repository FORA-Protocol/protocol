package harnessboundary_test

// ADR-003 rule 5 in Go. Files of one package share one scope, so a test file is never
// imported: the harness depends on a test file by naming something declared in it.
// The test type-checks the _test.go files of every package under sdk/go, each with
// the package's other files and under every build tag, and refuses a _test.go file
// that declares no test (harness) when it names a declaration of a _test.go file
// that declares one. It reads the files sdk/go/internal/guardscan walks, with no
// exemption, the file set the other structural guards read. Imports are stubbed: only
// names the package declares matter.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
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

// crossings lists, in order, each name a harness file of a package uses that a test
// file of the same package declares.
func crossings(fset *token.FileSet, groups map[string][]*ast.File, harness, tests map[string]bool) []string {
	var found []string
	for key, files := range groups {
		info := &types.Info{Uses: map[*ast.Ident]types.Object{}}
		conf := types.Config{Importer: stubImporter{}, Error: func(error) {}}
		pkg, _ := conf.Check(key, fset, files, info)
		for id, obj := range info.Uses {
			user, owner := fset.File(id.Pos()).Name(), fset.File(obj.Pos())
			if obj.Pkg() == pkg && owner != nil && harness[user] && tests[owner.Name()] {
				found = append(found, fset.Position(id.Pos()).String()+": "+id.Name+" is declared in "+owner.Name())
			}
		}
	}
	slices.Sort(found)
	return found
}

func TestNoHarnessFileNamesADeclarationOfATestFile(t *testing.T) {
	fset := token.NewFileSet()
	groups := packages(t, fset, os.DirFS(guardscan.Root), guardscan.Root)
	harness := map[string]bool{} // _test.go files that declare no test
	tests := map[string]bool{}   // _test.go files that declare one
	for _, files := range groups {
		for _, f := range files {
			if name := fset.File(f.Pos()).Name(); strings.HasSuffix(name, "_test.go") {
				harness[name], tests[name] = !declaresTest(f), declaresTest(f)
			}
		}
	}
	// The scan must have read the harness: a wrong root would find no crossing.
	if legs := filepath.Join(guardscan.Root, "connect", "root_cas_legs_test.go"); !harness[legs] {
		t.Fatalf("harnessboundary: %s is not among the harness files read: %d read", legs, len(harness))
	}
	for _, c := range crossings(fset, groups, harness, tests) {
		t.Errorf("harnessboundary: a harness file names a declaration of a test file: %s", c)
	}
}
