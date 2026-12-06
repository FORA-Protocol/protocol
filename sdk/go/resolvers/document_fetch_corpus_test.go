package resolvers

// Go replay of the document-fetch corpus (document-fetch-vectors.json).
//
// The corpus is the cross-language contract for the status a document read is
// answered with, so Go replays it too rather than only emitting it — a corpus its own
// oracle does not consume proves nothing about the oracle.
//
// The emitter and the replay are deliberately not the same code path: the emitter
// records which verdict the read reported, and this asserts each recorded verdict
// against the sentinels themselves. It also holds what every vector shares: a failure
// is always ErrDirectoryUnavailable and never ErrUnknownKey, and it never carries the
// Location the server chose.

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

func TestDocumentFetchCorpusReplay(t *testing.T) {
	path := filepath.Join("testdata", "document-fetch-vectors.json")
	var doc struct {
		Vectors []documentFetchVector `json:"vectors"`
	}
	if err := vectorio.Load(path, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Vectors) == 0 {
		t.Fatalf("%s carries no vectors — the replay would assert nothing", path)
	}
	controls := map[string]bool{}
	for _, v := range doc.Vectors {
		if v.Outcome == vectorio.Accepted {
			controls[v.Read] = true
		}
		t.Run(v.Name, func(t *testing.T) { replayDocumentFetch(t, v) })
	}
	for _, read := range []string{"key_directory", "document"} {
		if !controls[read] {
			t.Errorf("no %s vector is read: the corpus has no control for that read", read)
		}
	}
}

// replayDocumentFetch reads v's answer and holds the error to v's recorded verdict.
func replayDocumentFetch(t *testing.T, v documentFetchVector) {
	t.Helper()
	if v.Read != "key_directory" && v.Read != "document" {
		t.Fatalf("read %q is neither key_directory nor document", v.Read)
	}
	err := readDocumentAnswer(t, v)
	if v.Outcome == vectorio.Accepted {
		if err != nil {
			t.Fatalf("the read failed for a vector recorded as ok: %v", err)
		}
		return
	}
	checkDocumentRefusal(t, v, err)
}

// checkDocumentRefusal holds the failure err of a read to v's recorded verdict.
func checkDocumentRefusal(t *testing.T, v documentFetchVector, err error) {
	t.Helper()
	if !errors.Is(err, ErrDirectoryUnavailable) || errors.Is(err, ErrUnknownKey) {
		t.Fatalf("err = %v, want ErrDirectoryUnavailable and never ErrUnknownKey", err)
	}
	// Which of the two narrower sentinels the failure carries, by verdict.
	want, known := map[string][2]bool{
		vectorio.Outcome("document_not_found"):    {true, false},
		vectorio.Outcome("redirect_refused"):      {false, true},
		vectorio.Outcome("directory_unavailable"): {false, false},
	}[v.Outcome]
	if !known {
		t.Fatalf("outcome %q is not one the corpus defines", v.Outcome)
	}
	if got := vectorio.Outcome(helpers.RefusalReason(err)); got != v.Outcome {
		t.Errorf("outcome = %q, want %q", got, v.Outcome)
	}
	got := [2]bool{errors.Is(err, ErrDocumentNotFound), errors.Is(err, ErrRedirectRefused)}
	if got != want {
		t.Errorf("err = %v: ErrDocumentNotFound, ErrRedirectRefused = %v, want %v", err, got, want)
	}
	if v.Location != "" && strings.Contains(err.Error(), v.Location) {
		t.Errorf("err = %q carries the Location the server chose", err)
	}
}
