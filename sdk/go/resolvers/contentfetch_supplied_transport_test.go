package resolvers_test

// ContentFetchOptions.Transport, the caller's own transport for the delivery fetch: a
// supplied transport is used exactly as given, and the https check stays above it.
// The transport is an in-memory recorder that answers; no socket is opened.

import (
	"context"
	"net/http"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/recorder"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// suppliedEdge is the recorder each test supplies: it answers every request with a
// 200 carrying "licensed".
func suppliedEdge() *recorder.Transport {
	return &recorder.Transport{Answer: recorder.Reply(http.StatusOK, nil, "licensed")}
}

func TestContentFetcher_DialsASuppliedTransportAsGiven(t *testing.T) {
	rt := suppliedEdge()
	fetcher := resolvers.NewContentFetcher(resolvers.ContentFetchOptions{Transport: rt})
	const target = "https://edge.example/doc?agent_id=tp"

	got, err := fetcher.Fetch(context.Background(), target, newPopSigner(t))
	if err != nil {
		t.Fatalf("fetch through the supplied transport: %v", err)
	}
	if seen := rt.Seen(); len(seen) != 1 || seen[0].Request.URL.String() != target {
		t.Fatalf("supplied transport saw %d requests, want exactly one for %s", len(seen), target)
	}
	if string(got.Body) != "licensed" {
		t.Errorf("body = %q, want the supplied transport's answer", got.Body)
	}
}

// A plaintext delivery URL is refused before the supplied transport sees it: the
// transport decides how a request is dialed, never whether a proof of possession may
// travel over plaintext.
func TestContentFetcher_RefusesPlaintextAboveASuppliedTransport(t *testing.T) {
	rt := suppliedEdge()
	fetcher := resolvers.NewContentFetcher(resolvers.ContentFetchOptions{Transport: rt})

	_, err := fetcher.Fetch(context.Background(), "http://edge.example/doc", newPopSigner(t))
	if reason := helpers.RefusalReason(err); reason != "scheme_refused" {
		t.Fatalf("error = %v (%q), want the https check's scheme_refused", err, reason)
	}
	if seen := rt.Seen(); len(seen) != 0 {
		t.Errorf("supplied transport saw %d requests; a plaintext URL must never reach it", len(seen))
	}
}
