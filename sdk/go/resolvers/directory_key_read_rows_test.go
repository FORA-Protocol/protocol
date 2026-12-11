package resolvers_test

// The directory-key-read corpus's row type and the resolution each row drives. The
// emitter writes the rows and the replay reads them, so they sit in a file that declares
// no test (ADR-003 rule 5).

import (
	"encoding/base64"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

// directoryKeyReadVector is one key directory body served as is, and whether a resolver
// hands out the valid key it lists.
type directoryKeyReadVector struct {
	Name string `json:"name"`
	// Face is the resolver that reads the directory: wba_key_resolver or
	// offer_key_resolver, as in the revocation-evaluation corpus.
	Face string `json:"face"`
	// Directory is the body served, under the Web Bot Auth directory media type.
	Directory map[string]any `json:"directory"`
	// Resolved is the x of the valid key the directory lists, the one resolved: on an
	// accepted row the resolver hands it out.
	Resolved string `json:"resolved"`
	// Outcome is accepted when the resolver hands out the valid key, or refused with the
	// token it reports for a body that is not a key set.
	Outcome string `json:"outcome"`
}

func (v directoryKeyReadVector) rowName() string    { return v.Name }
func (v directoryKeyReadVector) rowOutcome() string { return v.Outcome }

// resolveFromDirectoryBody serves v's directory as is and resolves the valid key it lists
// through v's face, and returns the outcome in the corpus format (faceOutcome).
func resolveFromDirectoryBody(t *testing.T, v directoryKeyReadVector) string {
	t.Helper()
	pub, err := base64.RawURLEncoding.DecodeString(v.Resolved)
	if err != nil {
		t.Fatalf("%s: resolved %q is not base64url: %v", v.Name, v.Resolved, err)
	}
	origin := stack.NewOrigin(t)
	origin.Directory(v.Directory)
	return faceOutcome(t, v.Name, v.Face, origin.Peer, pub)
}
