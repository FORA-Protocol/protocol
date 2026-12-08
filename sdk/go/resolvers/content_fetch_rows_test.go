package resolvers_test

// The content-leg corpus's location, its reader, its two row types, and the proof signer
// every fetch of it presents. The peer emitter writes the rows, and the in-process replay
// of the URL refusals and the peer replay of the reading vectors read them, so they sit in
// a file that declares no test (ADR-003 rule 5).

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// contentFetchVectorsPath is the committed content-leg corpus.
var contentFetchVectorsPath = filepath.Join("testdata", "content-fetch-vectors.json")

// loadContentFetchCorpus reads the committed corpus and fails unless both of its lists
// carry rows.
func loadContentFetchCorpus(t *testing.T) ([]contentFetchVector, []urlRefusalVector) {
	t.Helper()
	var doc struct {
		Vectors     []contentFetchVector `json:"vectors"`
		URLRefusals []urlRefusalVector   `json:"url_refusals"`
	}
	if err := vectorio.Load(contentFetchVectorsPath, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Vectors) == 0 {
		t.Fatalf("%s carries no vectors — the replay would assert nothing", contentFetchVectorsPath)
	}
	if len(doc.URLRefusals) == 0 {
		t.Fatalf("%s carries no url_refusals — the replay would assert nothing", contentFetchVectorsPath)
	}
	return doc.Vectors, doc.URLRefusals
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
	// "accepted" when the fetch succeeded, else "refused:" and the most specific
	// machine-readable answer: the edge's token when there is one, otherwise the failure class.
	// This is what a caller actually branches on (FetchError.ReasonOf).
	Outcome string `json:"outcome"`
	// The failure class, in the shared vocabulary. Empty when the fetch succeeded.
	FailureClass string `json:"failure_class"`
	// The edge's own refusal token, when the SDK was willing to repeat it.
	EdgeReason string `json:"edge_reason"`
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
	// "refused:" and what a caller branches on (FetchError.ReasonOf).
	Outcome string `json:"outcome"`
	// The failure class, in the shared vocabulary.
	FailureClass string `json:"failure_class"`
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
