package importclosure_test

// The walk the purity guards rely on, run on a module built for the test: it follows
// imports through other packages, ignores the standard library and imports only a test
// makes, and fails rather than returning a smaller closure when an import path does not
// map to a package.

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/importclosure"
)

const module = "example.test/m"

// writeModule lays out files (path relative to the module root → content) under a fresh
// directory and returns it.
func writeModule(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestWalkFollowsImportsThroughOtherPackages(t *testing.T) {
	root := writeModule(t, map[string]string{
		"go.mod":      "module " + module + "\n\ngo 1.26\n",
		"a/a.go":      "package a\n\nimport (\n\t_ \"" + module + "/b\"\n\t_ \"" + module + "/c\"\n)\n",
		"a/a_test.go": "package a\n\nimport _ \"" + module + "/d\"\n",
		"b/b.go":      "package b\n\nimport (\n\t\"fmt\"\n\n\t_ \"" + module + "/c\"\n)\n\nvar _ = fmt.Sprint\n",
		"c/c.go":      "package c\n",
		"d/d.go":      "package d\n",
	})
	got, err := importclosure.Walk(root, module, module+"/a")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{module + "/a", module + "/b", module + "/c"}
	if paths := slices.Sorted(maps.Keys(got)); !slices.Equal(paths, want) {
		t.Fatalf("closure = %v, want %v: transitive, without the standard library or a test-only import", paths, want)
	}
	if dir := got[module+"/c"]; dir != filepath.Join(root, "c") {
		t.Errorf("%s/c is at %s, want %s", module, dir, filepath.Join(root, "c"))
	}

	path, err := importclosure.ModulePath(root)
	if err != nil || path != module {
		t.Errorf("ModulePath = %q, %v; want %q", path, err, module)
	}
}

func TestWalkFailsOnAnImportItCannotMapToAPackage(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
	}{
		{"a missing directory", map[string]string{
			"a/a.go": "package a\n\nimport _ \"" + module + "/missing\"\n",
		}},
		{"a directory with test files only", map[string]string{
			"a/a.go":      "package a\n\nimport _ \"" + module + "/e\"\n",
			"e/e_test.go": "package e\n",
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := importclosure.Walk(writeModule(t, c.files), module, module+"/a")
			if err == nil {
				t.Fatal("the walk returned a closure; it must fail instead of leaving the package out")
			}
			if !strings.HasPrefix(err.Error(), "importclosure:") {
				t.Errorf("error %q does not say where it came from", err)
			}
		})
	}
}

// ImportUnder, the predicate of the neutrality guards, flags a real import spec of the
// prefix or under it, and neither a comment that mentions it, a path that only starts
// with the same text, nor a file without one.
func TestImportUnderReadsImportSpecs(t *testing.T) {
	const prefix = "connectrpc.com"
	cases := []struct{ name, src, want string }{
		{
			"a real import",
			"package p\n\nimport (\n\t\"errors\"\n\n\t\"connectrpc.com/connect\"\n)\n",
			"connectrpc.com/connect",
		},
		{"the prefix itself", "package p\n\nimport \"connectrpc.com\"\n", "connectrpc.com"},
		{"a path that shares the text only", "package p\n\nimport \"connectrpc.community/x\"\n", ""},
		{
			"a comment-only mention",
			"package p\n\n// This wraps connectrpc.com/validate, but imports nothing from it.\nimport \"sync\"\n",
			"",
		},
		{
			"a clean file",
			"package p\n\nimport (\n\t\"errors\"\n\n\tforav1 \"github.com/FORA-Protocol/protocol/gen/go/fora/v1\"\n)\n",
			"",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := importclosure.ImportUnder("synthetic.go", c.src, prefix)
			if err != nil || got != c.want {
				t.Errorf("ImportUnder = %q, %v; want %q", got, err, c.want)
			}
		})
	}
}

// A file the parser cannot read is an error, never a file without the import.
func TestImportUnderFailsOnSourceItCannotParse(t *testing.T) {
	_, err := importclosure.ImportUnder("synthetic.go", "package p\n\nimport (\n", "connectrpc.com")
	if err == nil || !strings.HasPrefix(err.Error(), "importclosure:") {
		t.Fatalf("ImportUnder of unparsable source: err = %v, want an importclosure error", err)
	}
}

// ImportsUnder reads every non-test file of the closure, counts them, and reports the
// offending import of each file that has one.
func TestImportsUnderReportsEachOffendingFileOfTheClosure(t *testing.T) {
	root := writeModule(t, map[string]string{
		"a/a.go":      "package a\n\nimport _ \"" + module + "/b\"\n",
		"a/a_test.go": "package a\n\nimport _ \"connectrpc.com/validate\"\n",
		"b/b.go":      "package b\n\nimport _ \"connectrpc.com/connect\"\n",
		"b/c.go":      "package b\n",
	})
	closure, err := importclosure.Walk(root, module, module+"/a")
	if err != nil {
		t.Fatal(err)
	}
	found, read, err := importclosure.ImportsUnder(root, closure, "connectrpc.com")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{filepath.Join("b", "b.go"): "connectrpc.com/connect"}
	if !maps.Equal(found, want) || read != 3 {
		t.Fatalf("ImportsUnder = %v over %d files, want %v over 3", found, read, want)
	}
}
