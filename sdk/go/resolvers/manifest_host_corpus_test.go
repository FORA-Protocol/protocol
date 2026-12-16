package resolvers_test

// Go replay of the manifest-host corpus (manifest-host-vectors.json): each face that reads
// /.well-known/fora.json is handed the row's host through a recording client, the surface
// the Python and TypeScript replays use, and must dial the row's expected_host or refuse
// with the row's token, dialling nothing.

import (
	"path/filepath"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

func TestManifestHostCorpusReplays(t *testing.T) {
	t.Parallel()
	var doc manifestHostCorpus
	if err := vectorio.Load(filepath.Join("testdata", "manifest-host-vectors.json"), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Vectors) == 0 {
		t.Fatal("the manifest-host corpus carries no rows")
	}
	for _, v := range doc.Vectors {
		t.Run(vectorio.Pointer("manifest-host", v.Name), func(t *testing.T) {
			t.Parallel()
			got := driveManifestHostRead(t, v.Name, v.Face, v.Host)
			if got != v {
				t.Fatalf("the read came to %+v, the row records %+v", got, v)
			}
		})
	}
}
