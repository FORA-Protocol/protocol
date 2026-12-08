package resolvers_test

// ContentFetchOptions.Transport, the caller's own transport for the delivery fetch: a
// supplied transport is used exactly as given, and the https check stays above it.
// The transport is a user's client that records each URL and answers; it dials nothing
// (harness.Recording).

import (
	"context"
	"crypto/x509"
	"slices"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// suppliedEdge is the answer of the transport each test supplies: a 200 carrying "licensed".
// The transport records each URL it is sent in a harness.Recorder.
var suppliedEdge = harness.Bytes([]byte("licensed"))

// suppliedOptions is the options of a fetcher that sends through a transport recording into rec.
func suppliedOptions(t *testing.T, rec *harness.Recorder) resolvers.ContentFetchOptions {
	t.Helper()
	return resolvers.ContentFetchOptions{
		Transport: harness.OwnTransport(t, harness.Target{}, harness.Recording(rec, suppliedEdge)),
	}
}

// fetchSupplied fetches one https URL with opts and requires that the supplied transport saw
// exactly that URL, returning the body the fetch read.
func fetchSupplied(t *testing.T, opts resolvers.ContentFetchOptions, rec *harness.Recorder) string {
	t.Helper()
	const target = "https://edge.example/doc?agent_id=tp"
	got, err := resolvers.NewContentFetcher(opts).Fetch(context.Background(), target, newPopSigner(t))
	if err != nil {
		t.Fatalf("fetch through the supplied transport: %v", err)
	}
	if seen := rec.URLs(); !slices.Equal(seen, []string{target}) {
		t.Fatalf("supplied transport saw %q, want exactly %q", seen, target)
	}
	return string(got.Body)
}

func TestContentFetcher_DialsASuppliedTransportAsGiven(t *testing.T) {
	var rec harness.Recorder
	if body := fetchSupplied(t, suppliedOptions(t, &rec), &rec); body != "licensed" {
		t.Errorf("body = %q, want the supplied transport's answer", body)
	}
}

// A plaintext delivery URL is refused before the supplied transport sees it: the
// transport decides how a request is dialed, never whether a proof of possession may
// travel over plaintext.
func TestContentFetcher_RefusesPlaintextAboveASuppliedTransport(t *testing.T) {
	var rec harness.Recorder
	fetcher := resolvers.NewContentFetcher(suppliedOptions(t, &rec))

	_, err := fetcher.Fetch(context.Background(), "http://edge.example/doc", newPopSigner(t))
	if reason := helpers.RefusalReason(err); reason != "scheme_refused" {
		t.Fatalf("error = %v (%q), want the https check's scheme_refused", err, reason)
	}
	if got := rec.URLs(); len(got) != 0 {
		t.Errorf("supplied transport saw %q; a plaintext URL must never reach it", got)
	}
}

// A supplied Transport wins over BaseTransport and RootCAs: a fetcher built with all
// three dials the supplied transport. RootCAs is a pool that holds no certificate, so the
// transport the fetcher builds itself would refuse the request with trust's empty-pool
// error, before any dial; nothing here opens a socket either way.
func TestContentFetcher_ASuppliedTransportWinsOverTheBaseAndTheRoots(t *testing.T) {
	var rec harness.Recorder
	opts := suppliedOptions(t, &rec)
	opts.BaseTransport = harness.GuardedBase(t)
	opts.RootCAs = x509.NewCertPool()

	fetchSupplied(t, opts, &rec)
}
