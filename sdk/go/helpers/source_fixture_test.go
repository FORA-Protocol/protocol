package helpers_test

// What the source guards of this package read: the package's sources and its import
// closure.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/importclosure"
)

// helpersClosure returns the module root, the module path, and the directory of every
// package of this module that sdk/go/helpers is built from, helpers included, keyed by
// import path. Both purity guards of this package scan it.
func helpersClosure(t *testing.T) (root, module string, closure map[string]string) {
	t.Helper()
	root = filepath.Join("..", "..", "..")
	module, err := importclosure.ModulePath(root)
	if err != nil {
		t.Fatal(err)
	}
	closure, err = importclosure.Walk(root, module, module+"/sdk/go/helpers")
	if err != nil {
		t.Fatal(err)
	}
	// Pinned, so a closure that stopped reaching them fails here instead of scanning
	// less: helpers itself, the canonical renderer it calls, and the wire types it reads.
	for _, pkg := range []string{"sdk/go/helpers", "sdk/go/internal/canonicalsign", "gen/go/fora/v1"} {
		if _, ok := closure[module+"/"+pkg]; !ok {
			t.Fatalf("the closure of sdk/go/helpers no longer reaches %s, so the purity guards would not scan it", pkg)
		}
	}
	return root, module, closure
}

// readHelperSource returns the source of a helper file in this package
// directory. The guard reads source text on purpose: the disease it pins is a
// source-level construction choice with no runtime-observable footprint.
func readHelperSource(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(b)
}
