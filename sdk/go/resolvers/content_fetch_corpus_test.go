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
	"errors"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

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
			if got := ferr.Failure.String(); got != v.FailureClass {
				t.Errorf("failure class = %q, want %q", got, v.FailureClass)
			}
			if got := vectorio.Outcome(ferr.ReasonOf()); got != v.Outcome {
				t.Errorf("outcome = %q, want %q", got, v.Outcome)
			}
		})
	}
}
