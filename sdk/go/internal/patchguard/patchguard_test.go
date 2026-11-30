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
// In Go the SDK's root is sdk/go, its files are every Go file the go tool reads (the
// walk is sdk/go/internal/guardscan's), and a test file is a file whose name ends in
// _test.go. Each directory's files are read with go/parser and type-checked with
// go/types, imports left unresolved, so a name is resolved by its scope and a local
// variable or function that shadows a package-level one or a builtin is not a finding.
// A finding is a write whose target is, or is a field, element, slice or pointee of, a
// package-level variable declared in a non-test file of an SDK package: of the test's
// own package by its bare name, of any SDK package by its qualified name. A write is an
// assignment (=, an assignment operator, ++, --, or a range clause with =) to the
// target, or a call of the builtin clear, copy or append with the target as its first
// argument, the three builtins that write a variable's elements without an assignment.
// Taking a variable's address, calling a method on it, passing it to any other function
// (slices.Sort, for one), or reaching it through a dot import or through reflect is not
// caught.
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
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/guardscan"
)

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

// elementWriters is the builtins that write the elements of their first argument.
var elementWriters = map[string]bool{"clear": true, "copy": true, "append": true}

// targets returns the expressions node writes to: the left side of an assignment, the
// operand of ++ or --, the key and value of a range clause with =, and the first
// argument of a call of a builtin in elementWriters.
func (p patches) targets(node ast.Node) []ast.Expr {
	switch s := node.(type) {
	case *ast.AssignStmt:
		return s.Lhs
	case *ast.IncDecStmt:
		return []ast.Expr{s.X}
	case *ast.RangeStmt:
		if s.Tok == token.ASSIGN {
			return []ast.Expr{s.Key, s.Value}
		}
	case *ast.CallExpr:
		if id, ok := s.Fun.(*ast.Ident); ok && len(s.Args) > 0 {
			if b, ok := p.uses[id].(*types.Builtin); ok && elementWriters[b.Name()] {
				return s.Args[:1]
			}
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
		for _, e := range p.targets(n) {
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

// root strips the field, element, slice, pointee and parenthesis wrappers off a target,
// down to the identifier or the package-qualified name it starts from.
func (p patches) root(e ast.Expr) ast.Expr {
	for {
		if inner := unwrapped(e); inner != nil {
			e = inner
			continue
		}
		x, ok := e.(*ast.SelectorExpr)
		if !ok {
			return e
		}
		if id, ok := x.X.(*ast.Ident); ok {
			if _, pkg := p.pkgName(id); pkg {
				return x
			}
		}
		e = x.X
	}
}

// unwrapped returns the operand of an element, slice, pointee or parenthesis wrapper,
// or nil when e is none of them.
func unwrapped(e ast.Expr) ast.Expr {
	switch x := e.(type) {
	case *ast.ParenExpr:
		return x.X
	case *ast.StarExpr:
		return x.X
	case *ast.IndexExpr:
		return x.X
	case *ast.IndexListExpr:
		return x.X
	case *ast.SliceExpr:
		return x.X
	}
	return nil
}

// variable reports whether e is, or is a field, element, slice or pointee of, an SDK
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

// sdk is every directory of an SDK's root, parsed, with the package-level variables of
// each package.
type sdk struct {
	fset *token.FileSet
	dirs map[string]pkgFiles
	vars sdkVars
	root string // the import path of the SDK's root
}

// load parses every Go file under fsys that table does not exempt, fsys being the SDK's
// root whose import path is root.
func load(t *testing.T, fsys fs.FS, root string, table *guardscan.Table) sdk {
	t.Helper()
	dirs, err := guardscan.Walk(fsys, table)
	if err != nil {
		t.Fatal(err)
	}
	s := sdk{fset: token.NewFileSet(), dirs: map[string]pkgFiles{}, vars: sdkVars{}, root: root}
	for dir, names := range dirs {
		s.dirs[dir] = parseDir(t, s.fset, fsys, dir, names)
		s.vars[path.Join(root, dir)] = packageVars(s.dirs[dir].library)
	}
	return s
}

// findings returns each finding in the test files of dir, keyed by path.
func (s sdk) findings(dir string, out map[string][]string) {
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
		if got := (patches{s.fset, uses, s.vars, path.Join(s.root, dir)}).of(f); len(got) > 0 {
			out[name] = got
		}
	}
}

// findings returns each finding in the test files under fsys, the SDK's root whose
// import path is root, keyed by path. It reads no file table exempts, and fails on an
// exemption that matches no file.
func findings(t *testing.T, fsys fs.FS, root string, table *guardscan.Table) map[string][]string {
	t.Helper()
	s := load(t, fsys, root, table)
	out := map[string][]string{}
	for dir := range s.dirs {
		s.findings(dir, out)
	}
	return out
}

func TestNoGoSDKTestAssignsAPackageLevelVariable(t *testing.T) {
	sdk := os.DirFS(guardscan.Root)
	for name, got := range findings(t, sdk, path.Join(modulePath(t), "sdk/go"), guardscan.New(exemptions...)) {
		t.Errorf("sdk/go/%s writes SDK package-level state (%s); pass what the test needs "+
			"through the public API instead", name, strings.Join(got, ", "))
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
var Prefixes = []string{"10.0.0.0/8"}
`

// plantedRoot is the import path the planted SDK's root takes.
const plantedRoot = "example.test/sdk/go"

// planted overwrites SDK state in every form the guard claims to catch, and leaves it
// alone in the forms it must not count. Each case is one test file beside plantedLib;
// want is each finding it holds, as "line:column name".
var planted = []struct {
	name, path, src string
	want            []string
}{
	{"a bare assignment in the package's own test", "p/a_test.go", `package p
func f() { Classifier = nil }
`, []string{"2:12 Classifier"}},
	{"an assignment operator, ++ and --", "p/a_test.go", `package p
func f() { limit += 1; limit++; limit-- }
`, []string{"2:12 limit", "2:24 limit", "2:33 limit"}},
	{"a field, an element and a pointee", "p/a_test.go", `package p
func f() { conf.n = 1; table["k"] = 1; *conf = cfg{}; arr[0] = 1; (limit) = 2 }
`, []string{"2:12 conf", "2:24 table", "2:40 conf", "2:55 arr", "2:67 limit"}},
	{"a range clause with =", "p/a_test.go", `package p
func f() { for limit = range 3 {} }
`, []string{"2:16 limit"}},
	{"clear, copy and append on a variable, an element and a slice", "p/a_test.go", `package p
func f() { clear(table); clear(Prefixes); copy(Prefixes, nil); copy(arr[:], nil) }
func g() { _ = append(Prefixes[:0], "x"); clear(conf.list) }
`, []string{
		"2:18 table", "2:32 Prefixes", "2:48 Prefixes", "2:69 arr", "3:23 Prefixes", "3:49 conf",
	}},
	{"a builtin on another SDK package's variable", "r/a_test.go", `package r
import "example.test/sdk/go/p"
func f() { clear(p.Prefixes); copy(p.Prefixes[1:], nil) }
`, []string{"3:18 example.test/sdk/go/p.Prefixes", "3:36 example.test/sdk/go/p.Prefixes"}},
	{"a save and a deferred restore", "p/a_test.go", `package p
func f() { old := Classifier; Classifier = nil; defer func() { Classifier = old }() }
`, []string{"2:31 Classifier", "2:64 Classifier"}},
	{"the external test package", "p/a_test.go", `package p_test
import "example.test/sdk/go/p"
func f() { p.Classifier = nil }
`, []string{"3:12 example.test/sdk/go/p.Classifier"}},
	{"an aliased import", "p/a_test.go", `package p_test
import q "example.test/sdk/go/p"
func f() { q.Classifier = nil }
`, []string{"3:12 example.test/sdk/go/p.Classifier"}},
	{"another SDK package's test", "r/a_test.go", `package r
import "example.test/sdk/go/p"
func f() { p.Classifier = nil }
`, []string{"3:12 example.test/sdk/go/p.Classifier"}},
	{"a read, a local that shadows, and the test's own variable", "p/a_test.go", `package p
var mine int
func f() { _ = Classifier; limit := 1; limit = 2; mine = limit }
`, nil},
	{"another module's variable", "p/a_test.go", `package p
import "net/http"
func f() { http.DefaultClient = nil }
`, nil},
	{"a mention in a comment, a method call and a taken address", "p/a_test.go", `package p
// Classifier = nil is named here and not run.
func f() { _ = conf.n; q := &limit; *q = 2 }
`, nil},
	{"a builtin that only reads, and a local function named like one", "p/a_test.go", `package p
func f() { mine := make([]string, 1); copy(mine, Prefixes); _ = len(Prefixes)
	copy := func([]string, []string) {}; copy(Prefixes, nil) }
`, nil},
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
		if !slices.Equal(got[c.path], c.want) || len(got) > 1 {
			t.Errorf("%s: caught %q, want %q in %s", c.name, got, c.want, c.path)
		}
	}
}
