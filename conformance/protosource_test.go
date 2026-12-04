package conformance

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"buf.build/go/protovalidate"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// contractSource is one contract file's .proto source, whole and split into lines.
type contractSource struct {
	path  string
	text  string
	lines []string
}

// contractSources reads the .proto source of every contract file, in Contract order.
// The descriptor keeps no comments, so a guard that reads a rule out of a comment
// reads the source. Contract carries the descriptor path (e.g. "fora/v1/fora.proto");
// the buf module root is ../proto relative to this package's directory.
func contractSources(t *testing.T) []contractSource {
	t.Helper()
	out := make([]contractSource, 0, len(Contract))
	for _, cf := range Contract {
		path := filepath.Join("..", "proto", cf.File.Path())
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		out = append(out, contractSource{path: path, text: string(b), lines: strings.Split(string(b), "\n")})
	}
	return out
}

// declaration returns the contract file and the index of the first of its lines that
// starts, after indentation, with decl, failing the test when no contract file
// declares it.
func declaration(t *testing.T, decl string) (contractSource, int) {
	t.Helper()
	for _, src := range contractSources(t) {
		for i, ln := range src.lines {
			if strings.HasPrefix(strings.TrimSpace(ln), decl) {
				return src, i
			}
		}
	}
	t.Fatalf("no contract file declares %q — this guard would assert nothing", decl)
	return contractSource{}, 0
}

// declComment returns the leading // block above decl's declaration, read from the
// proto source, which is where the rules a descriptor cannot carry are stated. The
// markers are stripped and the lines joined with a space, so a phrase the source wraps
// across two lines is still one string to search. It fails the test when the block is
// empty.
func declComment(t *testing.T, decl string) string {
	t.Helper()
	src, i := declaration(t, decl)
	var block []string
	for j := i - 1; j >= 0; j-- {
		trimmed := strings.TrimSpace(src.lines[j])
		if !strings.HasPrefix(trimmed, "//") {
			break
		}
		block = append([]string{strings.TrimSpace(strings.TrimPrefix(trimmed, "//"))}, block...)
	}
	if len(block) == 0 {
		t.Fatalf("%s: %s carries no leading comment — the rules it is supposed to state are gone", src.path, decl)
	}
	return strings.Join(block, " ")
}

// declaredCELIDsOf are the ids of the CEL rules md declares, on the message and on its fields.
func declaredCELIDsOf(md protoreflect.MessageDescriptor) []string {
	var ids []string
	if mr, err := protovalidate.ResolveMessageRules(md); err == nil && mr != nil {
		for _, r := range mr.GetCel() {
			ids = append(ids, r.GetId())
		}
	}
	for j := 0; j < md.Fields().Len(); j++ {
		if fr, err := protovalidate.ResolveFieldRules(md.Fields().Get(j)); err == nil && fr != nil {
			for _, r := range fr.GetCel() {
				ids = append(ids, r.GetId())
			}
		}
	}
	return ids
}
