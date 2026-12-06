package resolvers_test

// Go replay of the content-leg corpus's reading vectors: each recorded answer is served
// again by a live edge on the peer network, and the default fetcher, trusting the run's
// test CA, must read it the way the row records. The URL refusals, which dial nothing,
// are replayed in process (content_fetch_corpus_test.go).

import (
	"context"
	"errors"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

func TestPeerContentFetchCorpusReplay(t *testing.T) {
	vectors, _ := loadContentFetchCorpus(t)
	for _, v := range vectors {
		t.Run(vectorio.Pointer("content-fetch.vectors", v.Name), func(t *testing.T) {
			edge := resolvers.AnsweringPeerForTest(t, v.Status, v.Body, v.ContentType)
			content, err := resolvers.NewContentFetcher(resolvers.ContentFetchOptions{RootCAs: edge.Trust}).
				Fetch(context.Background(), edge.URL+"/asset", stubProofSigner{})
			assertContentReading(t, v, content, err)
		})
	}
}

// assertContentReading fails unless the fetch's result, content or err, is what the row
// records: the media type of a successful fetch, or the failure class, the edge's token
// and what a caller branches on.
func assertContentReading(t *testing.T, v contentFetchVector, content resolvers.Content, err error) {
	t.Helper()
	if v.Outcome == vectorio.Accepted {
		if err != nil {
			t.Fatalf("fetch failed for a vector recorded as OK: %v", err)
		}
		if content.MIMEType != v.MIMEType {
			t.Errorf("mime type = %q, want %q", content.MIMEType, v.MIMEType)
		}
		return
	}
	var ferr *resolvers.FetchError
	if !errors.As(err, &ferr) {
		t.Fatalf("want a typed FetchError, got %v", err)
	}
	if got := ferr.Failure.String(); got != v.FailureClass {
		t.Errorf("failure class = %q, want %q", got, v.FailureClass)
	}
	if ferr.Reason != v.EdgeReason {
		t.Errorf("edge reason = %q, want %q", ferr.Reason, v.EdgeReason)
	}
	if got := vectorio.Outcome(ferr.ReasonOf()); got != v.Outcome {
		t.Errorf("outcome = %q, want %q", got, v.Outcome)
	}
}
