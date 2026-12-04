package resolvers_test

// ContentFetchOptions.Transport, the caller's own transport for the delivery fetch: a
// supplied transport is used exactly as given, and the https check stays above it.
// The transport is an in-memory recorder that answers; no socket is opened.

import (
	"context"
	"crypto/x509"
	"net/http"
	"slices"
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
	if got := rt.URLs(); !slices.Equal(got, []string{target}) {
		t.Fatalf("supplied transport saw %q, want exactly %q", got, target)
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
	if got := rt.URLs(); len(got) != 0 {
		t.Errorf("supplied transport saw %q; a plaintext URL must never reach it", got)
	}
}

// A supplied Transport wins over BaseTransport and RootCAs: a fetcher built with all
// three dials the supplied transport. RootCAs is a pool that holds no certificate, so the
// transport the fetcher builds itself would refuse the request with trust's empty-pool
// error, before any dial; nothing here opens a socket either way.
func TestContentFetcher_ASuppliedTransportWinsOverTheBaseAndTheRoots(t *testing.T) {
	rt := suppliedEdge()
	fetcher := resolvers.NewContentFetcher(resolvers.ContentFetchOptions{
		Transport:     rt,
		BaseTransport: &http.Transport{},
		RootCAs:       x509.NewCertPool(),
	})
	const target = "https://edge.example/doc?agent_id=tp"

	if _, err := fetcher.Fetch(context.Background(), target, newPopSigner(t)); err != nil {
		t.Fatalf("fetch with all three options set: %v; want it sent through the supplied transport", err)
	}
	if got := rt.URLs(); !slices.Equal(got, []string{target}) {
		t.Fatalf("supplied transport saw %q, want exactly %q", got, target)
	}
}
