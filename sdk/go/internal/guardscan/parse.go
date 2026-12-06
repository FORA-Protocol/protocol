package guardscan

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"path"
)

// Parse parses the Go file name of fsys into fset, which names it name.
func Parse(fset *token.FileSet, fsys fs.FS, name string) (*ast.File, error) {
	src, err := fs.ReadFile(fsys, name)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", name, err)
	}
	return f, nil
}

// StubImporter answers every import with an empty package, for a guard that type-checks
// to learn what a file's own package declares and needs nothing of its imports.
type StubImporter struct{}

// Import returns an empty, complete package named after the last element of p.
func (StubImporter) Import(p string) (*types.Package, error) {
	pkg := types.NewPackage(p, path.Base(p))
	pkg.MarkComplete()
	return pkg, nil
}
