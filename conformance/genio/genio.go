// Package genio is what the generators under conformance/ share: where they write, and in
// what form. Each of them emits one JSON file that a later step reads.
package genio

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// OutputPath is the file a generator writes: its first command-line argument when it has
// one, otherwise def.
func OutputPath(def string) string {
	if len(os.Args) > 1 {
		return os.Args[1]
	}
	return def
}

// WriteJSON writes v to path as JSON indented by two spaces and ended by a newline. The
// file is private to its owner; git records no more than the executable bit of a mode.
func WriteJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	if err := os.WriteFile(filepath.Clean(path), append(b, '\n'), 0o600); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}
