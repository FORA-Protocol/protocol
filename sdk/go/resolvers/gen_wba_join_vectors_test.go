package resolvers_test

// Golden-vector emitter for the cross-language fetcher-level host+port corpus:
// which URL the offer-directory fetch dials for a domain and a deprecated port, or
// which refusal it answers with. sdk/python `create_wba_offer_directory_fetch` and
// sdk/ts `createWBAOfferDirectoryFetch` REPLAY this corpus.
//
// This is the seam wba-url-vectors.json deliberately does not cover. That corpus
// pins the PURE builder, which takes the host as it is; this one pins what the fetcher
// builds its URL from. The three fetchers once joined a port onto the domain by three
// different rules; the port argument is deprecated now and accepts only https's
// default, so a fetcher dials the domain an offer names as it is, its own port
// included, and refuses every other port before anything is dialled.
//
// Each row's outcome and expected_host are what NewWBADirectoryFetcher did: the emitter
// drives it through a recording transport, records the token helpers.RefusalReason reads
// from its error (or "accepted"), and the host of the URL it dialled ("" when it dialled
// nothing). It fails when that differs from the intent table below.
//
// COVERAGE: (a) empty-port, (b) default-port ("443", https's default) and
// (c) domain-with-port-default-port: the domain is dialled as it is, its own port
// included; (d) plain-domain, (e) bare-ipv6, (f) bracketed-ipv6 and (g) domain-with-port:
// a port other than the default is refused:port_refused, whatever the domain;
// (h) empty-port-bare-ipv6: the bare literal ::1 does not form a URL, so the fetch is
// refused:malformed_url.
//
// DETERMINISM: the inputs are fixed literals, so re-running reproduces byte-identical
// output. `go test` asserts the committed file matches a fresh emit; a mismatch leaves a
// .got file beside the corpus (vectorio.Check).

import (
	"context"
	"net/url"
	"path/filepath"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// wbaJoinVector is one domain and port, the host the fetch dialled, and the fetch's
// outcome.
type wbaJoinVector struct {
	Label        string `json:"label"`
	Domain       string `json:"domain"`
	Port         string `json:"port"`
	ExpectedHost string `json:"expected_host"` // the host the Go fetch dialled; "" when it dialled nothing
	// Outcome is the fetcher's decision, in the one corpus format: "accepted" (the
	// fetch dials https://expected_host), or "refused:<token>" with the token from
	// sdk/parity/reasons.json, and then nothing is dialed.
	Outcome string `json:"outcome"`
}

type wbaJoinCorpus struct {
	Note    string          `json:"note"`
	Vectors []wbaJoinVector `json:"vectors"`
}

// driveWBADirectoryFetch runs NewWBADirectoryFetcher for domain and port through a
// recording transport, and returns the row it produced.
func driveWBADirectoryFetch(t *testing.T, label, domain, port string) wbaJoinVector {
	t.Helper()
	rec := &harness.Recorder{}
	own := harness.OwnClient(t, harness.Target{}, harness.Recording(rec, emptyDirectory))
	_, err := resolvers.NewWBADirectoryFetcher(own, "", port)(context.Background(), domain)
	v := wbaJoinVector{Label: label, Domain: domain, Port: port, Outcome: vectorio.Outcome(helpers.RefusalReason(err))}
	urls := rec.URLs()
	switch {
	case len(urls) > 1:
		t.Fatalf("%s: the fetch dialled %v, at most one request was expected", label, urls)
	case len(urls) == 1:
		u, perr := url.Parse(urls[0])
		if perr != nil {
			t.Fatalf("%s: parse the dialled URL %q: %v", label, urls[0], perr)
		}
		v.ExpectedHost = u.Host
	}
	if v.Outcome == vectorio.Accepted && err != nil {
		t.Fatalf("%s: the fetch failed with no refusal token: %v", label, err)
	}
	return v
}

func buildWBAJoinCorpus(t *testing.T) wbaJoinCorpus {
	t.Helper()
	rows := []struct{ label, domain, port, want string }{
		{"empty-port", "exchange.example", "", "accepted"},
		{"default-port", "exchange.example", "443", "accepted"},
		{"domain-with-port-default-port", "exchange.example:8443", "443", "accepted"},
		{"plain-domain", "exchange.example", "8443", "refused:port_refused"},
		{"bare-ipv6", "::1", "8443", "refused:port_refused"},
		{"bracketed-ipv6", "[::1]", "8443", "refused:port_refused"},
		{"domain-with-port", "exchange.example:8443", "9000", "refused:port_refused"},
		{"empty-port-bare-ipv6", "::1", "", "refused:malformed_url"},
	}
	vectors := make([]wbaJoinVector, 0, len(rows))
	for _, r := range rows {
		v := driveWBADirectoryFetch(t, r.label, r.domain, r.port)
		if v.Outcome != r.want {
			t.Fatalf("%s: the fetch answered %s, want %s", r.label, v.Outcome, r.want)
		}
		vectors = append(vectors, v)
	}
	return wbaJoinCorpus{
		Note: "fetcher-level host+port corpus, produced by driving the sdk/go NewWBADirectoryFetcher " +
			"through a recording transport; go/py/ts all replay it and must match every row. outcome is " +
			"the fetcher's decision: accepted rows dial https://expected_host, the domain as the offer " +
			"names it; the port argument is deprecated and accepts only https's default, so a row naming " +
			"another port is refused:port_refused, and a domain that does not form a URL is " +
			"refused:malformed_url; a refused row dials nothing and its expected_host is empty",
		Vectors: vectors,
	}
}

// TestGenerateWBAJoinVector emits the host+port corpus. It asserts the committed file
// is byte-identical to a fresh emit; a mismatch leaves a .got file beside the corpus
// (vectorio.Check).
func TestGenerateWBAJoinVector(t *testing.T) {
	t.Parallel()
	vectorio.Require(t, filepath.Join("testdata", "wba-join-vectors.json"), buildWBAJoinCorpus(t))
}
