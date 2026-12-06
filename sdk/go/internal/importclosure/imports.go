package importclosure

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
)

// ImportUnder parses a Go file and returns the first import path it names that is
// prefix or lies under it, or "" when it names none. src is the source to parse, or
// nil to read filename. Only import specs count, so a path a comment mentions does
// not.
func ImportUnder(filename string, src any, prefix string) (string, error) {
	imports, err := importsOf(filename, src)
	if err != nil {
		return "", err
	}
	for _, path := range imports {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return path, nil
		}
	}
	return "", nil
}

// ImportsUnder runs ImportUnder over every non-test Go file of closure, as Walk
// returns it. It returns the offending import of each file that has one, keyed by the
// file's path relative to root, and the number of files it read.
func ImportsUnder(root string, closure map[string]string, prefix string) (map[string]string, int, error) {
	found, read := map[string]string{}, 0
	for _, dir := range closure {
		files, err := SourceFiles(dir)
		if err != nil {
			return nil, read, err
		}
		for _, file := range files {
			read++
			path, err := ImportUnder(file, nil, prefix)
			if err != nil {
				return nil, read, err
			}
			if path != "" {
				name, _ := filepath.Rel(root, file)
				found[name] = path
			}
		}
	}
	return found, read, nil
}

// importsOf returns the import paths a file names.
func importsOf(filename string, src any) ([]string, error) {
	f, err := parser.ParseFile(token.NewFileSet(), filename, src, parser.ImportsOnly)
	if err != nil {
		return nil, fmtError(err)
	}
	out := make([]string, 0, len(f.Imports))
	for _, spec := range f.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return nil, fmtError(err)
		}
		out = append(out, path)
	}
	return out, nil
}
