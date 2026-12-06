package helpers

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// TestManifestVersionCorpusReplays drives every row of the shared corpus through
// CheckWellKnownManifestVersion and asserts the committed verdict. The emitter
// proves the file matches the oracle at emit time; this replay proves the oracle
// still agrees with the file, which is what the Python and TypeScript replays
// assert against their own ports.
func TestManifestVersionCorpusReplays(t *testing.T) {
	var doc struct {
		Cases []manifestVersionVector `json:"manifest_version"`
	}
	if err := vectorio.Load(filepath.Join("testdata", "manifest-version-vectors.json"), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Cases) == 0 {
		t.Fatal("corpus is empty; the replay would be vacuous")
	}
	var accepted, refused, absent int
	for _, c := range doc.Cases {
		if !c.Present {
			absent++
		}
		if c.Accepted {
			accepted++
		} else {
			refused++
		}
		requireManifestVersionVerdict(t, c)
	}
	if accepted == 0 || refused == 0 || absent == 0 {
		t.Fatalf("corpus must carry accepted, refused and absent rows; got %d/%d/%d", accepted, refused, absent)
	}
}

func requireManifestVersionVerdict(t *testing.T, c manifestVersionVector) {
	t.Helper()
	ver := c.Ver
	if !c.Present {
		ver = "" // an absent member arrives as the zero value in Go
	}
	err := CheckWellKnownManifestVersion(ver)
	switch {
	case c.Accepted:
		if err != nil {
			t.Errorf("%s: ver=%q present=%v: refused (%v), corpus says accepted", c.Name, c.Ver, c.Present, err)
		}
	case err == nil:
		t.Errorf("%s: ver=%q present=%v: accepted, corpus says refused", c.Name, c.Ver, c.Present)
	case !errors.Is(err, ErrManifestVersionRefused):
		t.Errorf("%s: error %v does not carry ErrManifestVersionRefused", c.Name, err)
	}
}
