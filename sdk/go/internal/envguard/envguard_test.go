// Package envguard holds the structural guard that keeps the Go SDK from reading the
// environment.
//
// The rule and its reason are AGENTS.md's, under "SDK code": the SDK's library code
// names no environment reader. The Python and TypeScript SDKs hold it with their own
// parsers (sdk/python/tests/test_guards_no_environment_reads.py and
// sdk/ts/tests/no-environment-reads.guard.test.ts). Every Go file the go tool reads is
// read (sdk/go/internal/guardscan walks them) except a path the exemption table names
// with its reason, and an exemption that matches no file fails the guard.
//
// In Go the SDK's root is sdk/go, the files are read with go/parser, and the set
// (envReaders) is the functions of os and syscall (and of golang.org/x/sys) that read
// or write the environment, including the ones that read HOME, the XDG variables or
// TMPDIR.
package envguard

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/guardscan"
)

// envReaders is the Go set of environment readers.
var envReaders = map[string]bool{
	"Getenv": true, "LookupEnv": true, "Environ": true, "ExpandEnv": true,
	"Setenv": true, "Unsetenv": true, "Clearenv": true,
	"UserHomeDir": true, "UserCacheDir": true, "UserConfigDir": true, "TempDir": true,
}

// exemptions is the guard's config: the only paths under sdk/go it does not read, each
// relative to the SDK's root, with its reason.
var exemptions = []guardscan.Exemption{
	{Pattern: regexp.MustCompile(`_test\.go$`), Reason: "the test files apply the SDK; they call t.Setenv to prove " +
		"the retired variables change nothing, and the vector emitters read FORA_UPDATE_VECTORS, " +
		"a separate inherited switch AGENTS.md tracks on its own"},
}

// readers returns each environment reader named in the Go source src, as
// "line:column name".
func readers(t *testing.T, name string, src []byte) []string {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	var found []string
	report := func(pos token.Pos, what string) {
		p := fset.Position(pos)
		found = append(found, fmt.Sprintf("%d:%d %s", p.Line, p.Column, what))
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.Ident:
			if envReaders[node.Name] {
				report(node.Pos(), node.Name)
			}
		case *ast.BasicLit:
			if node.Kind == token.STRING {
				if s, uerr := strconv.Unquote(node.Value); uerr == nil && envReaders[s] {
					report(node.Pos(), node.Value)
				}
			}
		}
		return true
	})
	return found
}

func TestNoGoSDKLibraryCodeReadsTheEnvironment(t *testing.T) {
	sdk := os.DirFS(guardscan.Root)
	dirs, err := guardscan.Walk(sdk, guardscan.New(exemptions...))
	if err != nil {
		t.Fatal(err)
	}
	for dir, names := range dirs {
		for _, name := range names {
			file := path.Join(dir, name)
			src, err := fs.ReadFile(sdk, file)
			if err != nil {
				t.Fatalf("read %s: %v", file, err)
			}
			for _, r := range readers(t, file, src) {
				t.Errorf("sdk/go/%s names an environment reader (%s); pass the value in through the API instead", file, r)
			}
		}
	}
}

// planted names an environment reader in every form the guard claims to catch. Each
// case is one file; want is each finding it holds, as "line:column name".
var planted = []struct {
	name, src string
	want      []string
}{
	{"each reader, qualified", `package p
import ("os"; "syscall")
var a, b, c, d = os.Getenv("X"), os.Environ, os.ExpandEnv, syscall.Environ
var e = func() { _, _ = os.LookupEnv("X"); _, _ = syscall.Getenv("X"); os.Clearenv() }
var f = func() { _ = os.Setenv("X", ""); _ = os.Unsetenv("X") }
var g, h, i, j = os.UserHomeDir, os.UserCacheDir, os.UserConfigDir, os.TempDir
`, []string{
		"3:21 Getenv", "3:37 Environ", "3:49 ExpandEnv", "3:68 Environ",
		"4:28 LookupEnv", "4:59 Getenv", "4:75 Clearenv", "5:25 Setenv", "5:49 Unsetenv",
		"6:21 UserHomeDir", "6:37 UserCacheDir", "6:54 UserConfigDir", "6:72 TempDir",
	}},
	{"an aliased import", `package p
import e "os"
var a = e.Getenv("X")
`, []string{"3:11 Getenv"}},
	{"a dot import", `package p
import . "os"
var a = Getenv("X")
`, []string{"3:9 Getenv"}},
	{"another package's reader", `package p
import "golang.org/x/sys/unix"
var a, _ = unix.Getenv("X")
`, []string{"3:17 Getenv"}},
	{"a reader held in a variable", `package p
import "os"
var read = os.LookupEnv
`, []string{"3:15 LookupEnv"}},
	{"a reflective lookup by name", `package p
import "reflect"
var m = reflect.ValueOf(nil).MethodByName("Getenv")
`, []string{`3:43 "Getenv"`}},
	{"an unrelated name that matches", `package p
type cfg struct{}
func (cfg) Environ() []string { return nil }
`, []string{"3:12 Environ"}},
	{"a mention in a comment, or in a longer string", `package p
import "os"
// os.Getenv is named here and not called.
var a = "os.Getenv(\"X\") // #"
var b = os.Args
`, nil},
	{"a name assembled at run time", `package p
var a = "Get" + "env"
`, nil},
}

// The guard is seen to fail: every form it claims to catch is caught, and a mention
// in a comment or a longer string is not.
func TestTheGuardCatchesEveryForm(t *testing.T) {
	for _, c := range planted {
		if got := readers(t, "planted.go", []byte(c.src)); !slices.Equal(got, c.want) {
			t.Errorf("%s: caught %q, want %q", c.name, got, c.want)
		}
	}
}

// The exemption table covers exactly the paths it names.
func TestTheExemptionsCoverOnlyTheirPaths(t *testing.T) {
	for path, want := range map[string]bool{
		"resolvers/guardedclient_test.go": true,
		"resolvers/guardedclient.go":      false,
		"resolvers/test.go":               false,
		"internal/peernet/proxy.go":       false,
	} {
		if got := guardscan.New(exemptions...).Covers(path); got != want {
			t.Errorf("exempt(%q) = %v, want %v", path, got, want)
		}
	}
}
