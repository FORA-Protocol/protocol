package guardscan

import (
	"fmt"
	"strings"
)

// Site is what a library-adoption guard requires of one source file.
type Site struct {
	// File names the file in a violation.
	File string
	// Required are substrings the file must hold: the library it composes.
	Required []string
	// Forbidden are substrings it must not hold: the hand-written copy of what the
	// library does.
	Forbidden []string
}

// Violations returns one message per required marker src lacks and per forbidden one
// it holds.
func (s Site) Violations(src string) []string {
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
