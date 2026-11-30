package main

import (
	"errors"
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"os"
	"path"
	"slices"
	"strings"

	"golang.org/x/exp/apidiff"
	"golang.org/x/tools/go/packages"
)

// loaded is a module's path and its compared packages, by directory relative to the
// module root ("." for the root package).
type loaded struct {
	path     string
	packages map[string]*types.Package
}

// load returns the module in dir and its packages, without the internal and main
// ones and the directories of skip. A package that does not type-check is an
// error: nothing about its API can be told.
func load(dir string, skip []string) (*loaded, error) {
	cfg := &packages.Config{
		Dir:  dir,
		Mode: packages.NeedName | packages.NeedTypes | packages.NeedModule,
		// The module is compared as published: a go.work around it is not.
		Env: append(os.Environ(), "GOWORK=off"),
	}
	pkgs, err := packages.Load(cfg, "./...")
	if err != nil {
		return nil, fmt.Errorf("loading the packages in %s: %w", dir, err)
	}
	if err := typeErrors(pkgs); err != nil {
		return nil, fmt.Errorf("the packages in %s do not type-check: %w", dir, err)
	}
	if len(pkgs) == 0 || pkgs[0].Module == nil {
		return nil, fmt.Errorf("no package of a module in %s", dir)
	}
	m := &loaded{path: pkgs[0].Module.Path, packages: map[string]*types.Package{}}
	for _, p := range pkgs {
		rel := strings.TrimPrefix(strings.TrimPrefix(p.PkgPath, m.path), "/")
		if rel == "" {
			rel = "."
		}
		if p.Name != "main" && !internal(rel) && !slices.Contains(skip, rel) {
			m.packages[rel] = p.Types
		}
	}
	return m, nil
}

// typeErrors returns the errors of loading pkgs, joined, or nil.
func typeErrors(pkgs []*packages.Package) error {
	var errs []error
	for _, p := range pkgs {
		for _, e := range p.Errors {
			errs = append(errs, e)
		}
	}
	return errors.Join(errs...)
}

// internal reports whether the package directory rel is internal to the module: no
// other module can import it.
func internal(rel string) bool {
	return slices.Contains(strings.Split(path.Clean(rel), "/"), "internal")
}

// packageChanges returns apidiff's incompatible changes from old to new, the
// package at dir on each side.
func packageChanges(dir string, old, new *types.Package) []row {
	values := changedStrings(dir, old, new)
	var rows []row
	for _, c := range apidiff.Changes(old, new).Changes {
		if c.Compatible {
			continue
		}
		r := row{Path: dir, Rule: "incompatible", Message: c.Message}
		if v, ok := values[c.Message]; ok {
			r.Symbol, r.Values = v.symbol, &v.values
		}
		rows = append(rows, r)
	}
	return rows
}

type changedString struct {
	symbol string
	values [2]string
}

// changedStrings returns each exported string constant of both packages whose value
// changed, by the message apidiff reports for it ("NAME: value changed from OLD to
// NEW", apidiff.go's constChanges), with its symbol, DIR.NAME, and both values.
func changedStrings(dir string, old, new *types.Package) map[string]changedString {
	found := map[string]changedString{}
	for _, name := range old.Scope().Names() {
		was, ok := exportedString(old, name)
		now, ok2 := exportedString(new, name)
		if !ok || !ok2 || constant.Compare(was, token.EQL, now) {
			continue
		}
		message := fmt.Sprintf("%s: value changed from %s to %s", name, was, now)
		values := [2]string{constant.StringVal(was), constant.StringVal(now)}
		found[message] = changedString{symbol: dir + "." + name, values: values}
	}
	return found
}

// exportedString returns the value of the exported string constant name in pkg.
func exportedString(pkg *types.Package, name string) (constant.Value, bool) {
	c, ok := pkg.Scope().Lookup(name).(*types.Const)
	if !ok || !c.Exported() || c.Val().Kind() != constant.String {
		return nil, false
	}
	return c.Val(), true
}
