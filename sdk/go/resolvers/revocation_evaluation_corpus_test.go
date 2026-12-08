package resolvers_test

// Go replay of the revocation-evaluation corpus (revocation-evaluation-vectors.json),
// through the public resolvers, one subtest per row named by its pointer. The rows serve
// their directories on port 443, so they run one at a time.

import (
	"path/filepath"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

func TestRevocationEvaluationCorpusReplay(t *testing.T) {
	var doc struct {
		Vectors []revocationEvaluationVector `json:"vectors"`
	}
	path := filepath.Join("testdata", "revocation-evaluation-vectors.json")
	if err := vectorio.Load(path, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Vectors) == 0 {
		t.Fatalf("%s carries no vectors — the replay would assert nothing", path)
	}
	for _, v := range doc.Vectors {
		t.Run(vectorio.Pointer("revocation-evaluation", v.Name), func(t *testing.T) {
			if got := resolveUnderRevocation(t, v); got != v.Outcome {
				t.Fatalf("%s resolved as %s, the row records %s", v.Name, got, v.Outcome)
			}
		})
	}
}
