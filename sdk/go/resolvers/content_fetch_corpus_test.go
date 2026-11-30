package resolvers_test

// Go replay of the content-leg corpus (content-fetch-vectors.json).
//
// The corpus is the cross-language contract for reading a delivery answer, so Go replays
// it too rather than only emitting it — a corpus its own oracle does not consume proves
// nothing about the oracle.
//
// The emitter and the replay are deliberately not the same code path: the emitter records
// what the fetcher DID, and this asserts the committed record still describes it. That is
// what makes the file a contract rather than a snapshot — a change to the classification,
// the token rule or the media-type reduction fails here with the case named, before the
// Python and TypeScript replays see it.
//
// The URL refusals are replayed here, in process: nothing they record dials. The reading
// vectors need a live edge, so their replay is a peer test
// (content_fetch_corpus_peer_test.go), and so is the emitter.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// contentFetchVectorsPath is the committed content-leg corpus.
var contentFetchVectorsPath = filepath.Join("testdata", "content-fetch-vectors.json")

// loadContentFetchCorpus reads the committed corpus and fails unless both of its lists
// carry rows.
func loadContentFetchCorpus(t *testing.T) ([]contentFetchVector, []urlRefusalVector) {
	t.Helper()
	raw, err := os.ReadFile(contentFetchVectorsPath)
	if err != nil {
		t.Fatalf("read %s: %v", contentFetchVectorsPath, err)
	}
	var doc struct {
		Vectors     []contentFetchVector `json:"vectors"`
		URLRefusals []urlRefusalVector   `json:"url_refusals"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse %s: %v", contentFetchVectorsPath, err)
	}
	if len(doc.Vectors) == 0 {
		t.Fatalf("%s carries no vectors — the replay would assert nothing", contentFetchVectorsPath)
	}
	if len(doc.URLRefusals) == 0 {
		t.Fatalf("%s carries no url_refusals — the replay would assert nothing", contentFetchVectorsPath)
	}
	return doc.Vectors, doc.URLRefusals
}

// The URL refusals through the default fetcher: the scheme gate is what refuses a
// plaintext or non-http delivery URL. Nothing here dials.
func TestContentFetchCorpusURLRefusalReplay(t *testing.T) {
	_, refusals := loadContentFetchCorpus(t)
	fetcher := resolvers.NewContentFetcher(resolvers.ContentFetchOptions{})
	for _, v := range refusals {
		t.Run(v.Name, func(t *testing.T) {
			_, err := fetcher.Fetch(context.Background(), v.URL, stubProofSigner{})
			var ferr *resolvers.FetchError
			if !errors.As(err, &ferr) {
				t.Fatalf("want a typed FetchError, got %v", err)
			}
			// The split the corpus exists to hold: a fault in the VALUE is malformed
			// and permanent, a refusal of the DIAL is unreachable and may not be.
			if got := ferr.Failure.String(); got != v.Failure {
				t.Errorf("failure = %q, want %q", got, v.Failure)
			}
			if got := ferr.ReasonOf(); got != v.ReasonOf {
				t.Errorf("reason_of = %q, want %q", got, v.ReasonOf)
			}
		})
	}
}

// contentFetchVector is one delivery answer and what a client must read out of it.
type contentFetchVector struct {
	Name string `json:"name"`
	// The status the edge answered with.
	Status int `json:"status"`
	// The body it answered with, verbatim.
	Body string `json:"body"`
	// The Content-Type it served, empty when it served none.
	ContentType string `json:"content_type"`
	// Whether the fetch succeeded.
	OK bool `json:"ok"`
	// The failure class, in the shared vocabulary. Empty when OK.
	Failure string `json:"failure"`
	// The edge's own refusal token, when the SDK was willing to repeat it.
	Reason string `json:"reason"`
	// The most specific machine-readable answer: the token when there is one,
	// otherwise the failure class. This is what a caller actually branches on.
	ReasonOf string `json:"reason_of"`
	// The media type a successful fetch reports. Empty when the fetch failed.
	MIMEType string `json:"mime_type"`
}

// urlRefusalVector is one delivery URL this leg declines before it dials, and the class
// it declines with.
//
// It is a SEPARATE list because it records a different question. The answers above are
// read from a server's reply; these are reached with no reply at all, and the split that
// matters is which of them is the URL's own fault — permanent, the caller must fix the
// value — and which is a dial that did not happen and may happen later. Those two land in
// different failure classes, and a port that folds them together puts a value that can
// never work into the retryable half.
type urlRefusalVector struct {
	Name string `json:"name"`
	// The URL handed to the fetch. Synthetic: a real delivery URL's query is a live
	// credential and this file is committed.
	URL string `json:"url"`
	// The failure class, in the shared vocabulary.
	Failure string `json:"failure"`
	// What a caller branches on.
	ReasonOf string `json:"reason_of"`
}

// stubProofSigner mints a fixed binding. What the proof CONTAINS is pinned by
// pop-vectors.json; here it only has to exist, so the reading of the answer is what the
// vectors record.
type stubProofSigner struct{}

func (stubProofSigner) SignFetch(context.Context, string) (helpers.AgentBinding, error) {
	return helpers.AgentBinding{
		AgentKey:       "stub-agent-key",
		SignatureInput: `sig1=("@method" "@target-uri");keyid="stub";alg="ed25519";created=1;expires=2`,
		Signature:      "sig1=:c3R1Yg==:",
	}, nil
}
