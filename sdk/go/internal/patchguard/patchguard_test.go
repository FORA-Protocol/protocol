// Package patchguard holds the structural guard that keeps the Go SDK's tests from
// assigning the SDK's package-level variables.
//
// The rule and its reason are AGENTS.md's, under "SDK code": no test overwrites the SDK's
// own module-level state. The Python and TypeScript SDKs hold it with their own parsers
// (sdk/python/tests/test_guards_no_sdk_patching.py and
// sdk/ts/tests/no-sdk-patching.guard.test.ts). Every test file is read except a path the
// exemption table names with its reason, and an exemption that matches no file fails the
// guard.
//
// In Go the SDK's root is sdk/go, and a test file is a file whose name ends in
// _test.go. Each directory's files are read with go/parser and type-checked with
// go/types, imports left unresolved, so a name is resolved by its scope and a local
// variable that shadows a package-level one is not a finding. A finding is an
// assignment (=, an assignment operator, ++, --, or a range clause with =) whose target
// is, or is a field, element or pointee of, a package-level variable declared in a
// non-test file of an SDK package: of the test's own package by its bare name, of any
// SDK package by its qualified name. Taking a variable's address, calling a method on
// it, or reaching it through a dot import or through reflect is not caught.
package patchguard

import (
	"bufio"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/guardscan"
)

// goRoot is sdk/go, relative to this package's directory (sdk/go/internal/patchguard).
const goRoot = "../.."

// goMod is the repository's go.mod, which names the module sdk/go belongs to.
const goMod = "../../../../go.mod"

// exemptions is the guard's config: the only test files under sdk/go it does not read,
// each relative to the SDK's root, with its reason. Nothing is exempt.
var exemptions = []guardscan.Exemption{}

// pkgFiles is one directory's Go files, parsed, split by role.
type pkgFiles struct {
	library, internal, external []*ast.File
}

// sdkVars maps the import path of each SDK package to the names of the package-level
// variables its non-test files declare.
type sdkVars map[string]map[string]bool

// modulePath reads the module path from the go.mod at goMod.
func modulePath(t *testing.T) string {
	t.Helper()
	f, err := os.Open(goMod)
	if err != nil {
		t.Fatalf("open %s: %v", goMod, err)
	}
	defer func() { _ = f.Close() }()
	scan := bufio.NewScanner(f)
	for scan.Scan() {
		if mod, ok := strings.CutPrefix(scan.Text(), "module "); ok {
			return strings.TrimSpace(mod)
		}
	}
	t.Fatalf("%s names no module", goMod)
	return ""
}

// packageVars returns the names of the package-level variables files declare.
func packageVars(files []*ast.File) map[string]bool {
	names := map[string]bool{}
	for _, f := range files {
		for _, decl := range f.Decls {
			for _, name := range varNames(decl) {
				names[name] = true
			}
		}
	}
	return names
}

// varNames returns the names a top-level declaration declares, if it declares variables.
func varNames(decl ast.Decl) []string {
	gen, ok := decl.(*ast.GenDecl)
	if !ok || gen.Tok != token.VAR {
		return nil
	}
	var out []string
	for _, spec := range gen.Specs {
		for _, name := range spec.(*ast.ValueSpec).Names {
			out = append(out, name.Name)
		}
	}
	return out
}

// checked type-checks files as one package, imports left unresolved, and returns
// which object each identifier uses. Errors are expected (no import resolves) and do
// not stop the check: names declared in the package resolve all the same.
func checked(fset *token.FileSet, files []*ast.File) map[*ast.Ident]types.Object {
	if len(files) == 0 {
		return nil
	}
	info := &types.Info{Uses: map[*ast.Ident]types.Object{}}
	conf := types.Config{Importer: noImports{}, Error: func(error) {}}
	_, _ = conf.Check(files[0].Name.Name, fset, files, info)
	return info.Uses
}

// noImports resolves no import, so the guard needs no build of the SDK's dependencies.
type noImports struct{}

func (noImports) Import(p string) (*types.Package, error) {
	return nil, fmt.Errorf("the guard resolves no import (%s)", p)
}

// targets returns the expressions node assigns to: the left side of an assignment, the
// operand of ++ or --, and the key and value of a range clause with =.
func targets(node ast.Node) []ast.Expr {
	switch s := node.(type) {
	case *ast.AssignStmt:
		return s.Lhs
	case *ast.IncDecStmt:
		return []ast.Expr{s.X}
	case *ast.RangeStmt:
		if s.Tok == token.ASSIGN {
			return []ast.Expr{s.Key, s.Value}
		}
	}
	return nil
}

// patches finds each assignment in a test file whose target is an SDK package-level
// variable declared in a non-test file.
type patches struct {
	fset *token.FileSet
	uses map[*ast.Ident]types.Object
	vars sdkVars
	own  string // the import path of the test file's directory
}

// of returns each finding in file, as "line:column name".
func (p patches) of(file *ast.File) []string {
	var found []string
	ast.Inspect(file, func(n ast.Node) bool {
		for _, e := range targets(n) {
			if name, ok := p.variable(e); ok {
				pos := p.fset.Position(e.Pos())
				found = append(found, fmt.Sprintf("%d:%d %s", pos.Line, pos.Column, name))
			}
		}
		return true
	})
	return found
}

// pkgName returns the import path of the package id names, if it names one.
func (p patches) pkgName(id *ast.Ident) (string, bool) {
	pkg, ok := p.uses[id].(*types.PkgName)
	if !ok {
		return "", false
	}
	return pkg.Imported().Path(), true
}

// root strips the field, element, pointee and parenthesis wrappers off a target, down
// to the identifier or the package-qualified name it starts from.
func (p patches) root(e ast.Expr) ast.Expr {
	for {
		switch x := e.(type) {
		case *ast.ParenExpr:
			e = x.X
		case *ast.StarExpr:
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.IndexListExpr:
			e = x.X
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok {
				if _, pkg := p.pkgName(id); pkg {
					return x
				}
			}
			e = x.X
		default:
			return e
		}
	}
}

// variable reports whether e is, or is a field, element or pointee of, an SDK
// package-level variable declared in a non-test file, and names it.
func (p patches) variable(e ast.Expr) (string, bool) {
	switch x := p.root(e).(type) {
	case *ast.SelectorExpr:
		imported, _ := p.pkgName(x.X.(*ast.Ident))
		return imported + "." + x.Sel.Name, p.vars[imported][x.Sel.Name]
	case *ast.Ident:
		v, ok := p.uses[x].(*types.Var)
		if !ok || v.Pkg() == nil || v.Parent() != v.Pkg().Scope() {
			return "", false
		}
		return x.Name, !isTest(p.fset.Position(v.Pos()).Filename) && p.vars[p.own][x.Name]
	}
	return "", false
}

func isTest(name string) bool { return strings.HasSuffix(name, "_test.go") }

// parseDir parses every Go file of one directory of fsys, splitting the test files of
// the package itself from those of its external test package (package <name>_test).
func parseDir(t *testing.T, fset *token.FileSet, fsys fs.FS, dir string, names []string) pkgFiles {
	t.Helper()
	var files pkgFiles
	for _, name := range names {
		rel := path.Join(dir, name)
		src, err := fs.ReadFile(fsys, rel)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		f, err := parser.ParseFile(fset, rel, src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", rel, err)
		}
		switch {
		case !isTest(name):
			files.library = append(files.library, f)
		case strings.HasSuffix(f.Name.Name, "_test"):
			files.external = append(files.external, f)
		default:
			files.internal = append(files.internal, f)
		}
	}
	return files
}

// ignoredDir reports whether the go tool ignores the directory d: testdata, or a name
// that starts with "." or "_".
func ignoredDir(p string, d fs.DirEntry) bool {
	return p != "." && (d.Name() == "testdata" || strings.HasPrefix(d.Name(), ".") ||
		strings.HasPrefix(d.Name(), "_"))
}

// goDirs returns each directory under fsys that holds Go files, with their names,
// skipping every directory the go tool ignores with everything under it.
func goDirs(t *testing.T, fsys fs.FS) map[string][]string {
	t.Helper()
	dirs := map[string][]string{}
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && ignoredDir(p, d):
			return fs.SkipDir
		case !d.IsDir() && strings.HasSuffix(p, ".go"):
			dirs[path.Dir(p)] = append(dirs[path.Dir(p)], d.Name())
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", goRoot, err)
	}
	return dirs
}

// sdk is every directory of an SDK's root, parsed, with the package-level variables of
// each package.
type sdk struct {
	fset *token.FileSet
	dirs map[string]pkgFiles
	vars sdkVars
	root string // the import path of the SDK's root
}

// load parses every Go file under fsys, the SDK's root whose import path is root.
func load(t *testing.T, fsys fs.FS, root string) sdk {
	t.Helper()
	s := sdk{fset: token.NewFileSet(), dirs: map[string]pkgFiles{}, vars: sdkVars{}, root: root}
	for dir, names := range goDirs(t, fsys) {
		s.dirs[dir] = parseDir(t, s.fset, fsys, dir, names)
		s.vars[path.Join(root, dir)] = packageVars(s.dirs[dir].library)
	}
	if len(s.dirs) == 0 {
		t.Fatalf("no Go file under %s; the guard would check nothing", root)
	}
	return s
}

// findings returns each finding in the test files of dir that table does not exempt,
// keyed by path.
func (s sdk) findings(dir string, table *guardscan.Table, out map[string][]string) {
	files := s.dirs[dir]
	byUses := map[*ast.File]map[*ast.Ident]types.Object{}
	internal := checked(s.fset, append(append([]*ast.File{}, files.library...), files.internal...))
	external := checked(s.fset, files.external)
	for _, f := range files.internal {
		byUses[f] = internal
	}
	for _, f := range files.external {
		byUses[f] = external
	}
	for f, uses := range byUses {
		name := s.fset.Position(f.Pos()).Filename
		if table.Covers(name) {
			continue
		}
		if got := (patches{s.fset, uses, s.vars, path.Join(s.root, dir)}).of(f); len(got) > 0 {
			out[name] = got
		}
	}
}

// findings returns each finding in the test files under fsys, the SDK's root whose
// import path is root, keyed by path; table records which exemptions covered a file.
func findings(t *testing.T, fsys fs.FS, root string, table *guardscan.Table) map[string][]string {
	t.Helper()
	s := load(t, fsys, root)
	out := map[string][]string{}
	for dir := range s.dirs {
		s.findings(dir, table, out)
	}
	return out
}

func TestNoGoSDKTestAssignsAPackageLevelVariable(t *testing.T) {
	table := guardscan.New(exemptions...)
	for name, got := range findings(t, os.DirFS(goRoot), path.Join(modulePath(t), "sdk/go"), table) {
		t.Errorf("sdk/go/%s assigns SDK package-level state (%s); pass what the test needs "+
			"through the public API instead", name, strings.Join(got, ", "))
	}
	for _, pattern := range table.Unused() {
		t.Errorf("the exemption %q matches no file; remove it", pattern)
	}
}

// plantedLib is the library file of the planted package p: one package-level variable
// of each kind a test could overwrite.
const plantedLib = `package p
var Classifier = func(string) bool { return true }
var limit = 3
var table = map[string]int{}
type cfg struct{ n int }
var conf = &cfg{}
var arr [2]int
`

// plantedRoot is the import path the planted SDK's root takes.
const plantedRoot = "example.test/sdk/go"

// planted overwrites SDK state in every form the guard claims to catch, and leaves it
// alone in the forms it must not count. Each case is one test file beside plantedLib;
// want is how many findings it holds.
var planted = []struct {
	name, path, src string
	want            int
}{
	{"a bare assignment in the package's own test", "p/a_test.go", `package p
func f() { Classifier = nil }
`, 1},
	{"an assignment operator, ++ and --", "p/a_test.go", `package p
func f() { limit += 1; limit++; limit-- }
`, 3},
	{"a field, an element and a pointee", "p/a_test.go", `package p
func f() { conf.n = 1; table["k"] = 1; *conf = cfg{}; arr[0] = 1; (limit) = 2 }
`, 5},
	{"a range clause with =", "p/a_test.go", `package p
func f() { for limit = range 3 {} }
`, 1},
	{"a save and a deferred restore", "p/a_test.go", `package p
func f() { old := Classifier; Classifier = nil; defer func() { Classifier = old }() }
`, 2},
	{"the external test package", "p/a_test.go", `package p_test
import "example.test/sdk/go/p"
func f() { p.Classifier = nil }
`, 1},
	{"an aliased import", "p/a_test.go", `package p_test
import q "example.test/sdk/go/p"
func f() { q.Classifier = nil }
`, 1},
	{"another SDK package's test", "r/a_test.go", `package r
import "example.test/sdk/go/p"
func f() { p.Classifier = nil }
`, 1},
	{"a read, a local that shadows, and the test's own variable", "p/a_test.go", `package p
var mine int
func f() { _ = Classifier; limit := 1; limit = 2; mine = limit }
`, 0},
	{"another module's variable", "p/a_test.go", `package p
import "net/http"
func f() { http.DefaultClient = nil }
`, 0},
	{"a mention in a comment, a method call and a taken address", "p/a_test.go", `package p
// Classifier = nil is named here and not run.
func f() { _ = conf.n; q := &limit; *q = 2 }
`, 0},
}

// The guard is seen to fail: every form it claims to catch is caught, and the forms it
// must not count are not.
func TestTheGuardCatchesEveryForm(t *testing.T) {
	for _, c := range planted {
		fsys := fstest.MapFS{
			"p/p.go": {Data: []byte(plantedLib)},
			c.path:   {Data: []byte(c.src)},
		}
		got := findings(t, fsys, plantedRoot, guardscan.New())
		if n := len(got[c.path]); n != c.want || len(got) > 1 {
			t.Errorf("%s: caught %v, want %d findings in %s", c.name, got, c.want, c.path)
		}
	}
}
