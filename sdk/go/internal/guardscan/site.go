package guardscan

import (
	"fmt"
	"go/scanner"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Site is what a source guard requires of one source file.
type Site struct {
	// File is the file Check reads, and names it in a violation.
	File string
	// Required are substrings the file must hold: the library it composes.
	Required []string
	// Forbidden are substrings it must not hold: the hand-written copy of what the
	// library does.
	Forbidden []string
}

// Check reads s.File and fails tb once per violation, or when the file cannot be read.
func (s Site) Check(tb testing.TB) {
	tb.Helper()
	src, err := os.ReadFile(filepath.Clean(s.File))
	if err != nil {
		tb.Fatalf("guardscan: read %s: %v", s.File, err)
	}
	for _, v := range s.Violations(string(src)) {
		tb.Error(v)
	}
}

// Violations returns one message per required marker the code of src lacks and per
// forbidden one it holds. Comments are not code: a comment that names the library does
// not compose it, and one that quotes the copy does not bring it back.
func (s Site) Violations(src string) []string {
	src = withoutComments(src)
	var out []string
	for _, required := range s.Required {
		if !strings.Contains(src, required) {
			out = append(out, fmt.Sprintf(
				"%s is missing %q; it must compose the library, not reinvent it", s.File, required))
		}
	}
	for _, forbidden := range s.Forbidden {
		if strings.Contains(src, forbidden) {
			out = append(out, fmt.Sprintf(
				"%s contains %q, a hand-written copy; route it through the library", s.File, forbidden))
		}
	}
	return out
}

// withoutComments returns the Go source src with every byte of its comments but the
// line ends blanked.
func withoutComments(src string) string {
	out := []byte(src)
	fset := token.NewFileSet()
	file := fset.AddFile("", fset.Base(), len(out))
	var s scanner.Scanner
	s.Init(file, []byte(src), nil, scanner.ScanComments)
	for pos, tok, lit := s.Scan(); tok != token.EOF; pos, tok, lit = s.Scan() {
		if tok != token.COMMENT {
			continue
		}
		start := file.Offset(pos)
		for i := start; i < start+len(lit); i++ {
			if out[i] != '\n' {
				out[i] = ' '
			}
		}
	}
	return string(out)
}
