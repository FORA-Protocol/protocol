package resolvers_test

// Golden-vector emitter for the cross-language directory-read corpus: which URL the
// offer-key resolver dials for an exchange domain, or which refusal it answers with.
// sdk/python `create_wba_offer_directory_fetch` and sdk/ts `createWBAOfferDirectoryFetch`
// REPLAY this corpus.
//
// This is the seam wba-url-vectors.json deliberately does not cover. That corpus
// pins the PURE builder, which takes the host as it is; this one pins what the resolver
// builds its URL from. The three readers once joined a port onto the domain by three
// different rules; a domain now names its own port when it needs one, and the read
// dials the domain an offer names as it is, over https alone.
//
// Each row's outcome and expected_host are what CachedOfferKeyResolver did: the emitter
// drives it through a recording client, records the token helpers.RefusalReason reads from
// its error (or "accepted" when it dialled), and the host of the URL it dialled ("" when it
// dialled nothing). It fails when that differs from the intent table below.
//
// COVERAGE: (a) plain-domain and (b) domain-with-port: the domain is dialled as it is,
// its own port included; (c) bracketed-ipv6: a bracketed literal is dialled as it is;
// (d) bare-ipv6: the bare literal ::1 does not form a URL, so the read is
// refused:malformed_url; (e) plaintext-origin: a reference that names http is refused
// before anything is dialled, refused:scheme_refused.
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

// wbaJoinVector is one domain, the host the read dialled, and the read's outcome.
type wbaJoinVector struct {
	Label        string `json:"label"`
	Domain       string `json:"domain"`
	ExpectedHost string `json:"expected_host"` // the host the Go read dialled; "" when it dialled nothing
	// Outcome is the read's decision, in the one corpus format: "accepted" (the read
	// dials https://expected_host), or "refused:<token>" with the token from
	// sdk/parity/reasons.json, and then nothing is dialed.
	Outcome string `json:"outcome"`
}

type wbaJoinCorpus struct {
	Note    string          `json:"note"`
	Vectors []wbaJoinVector `json:"vectors"`
}

// driveOfferDirectoryRead runs CachedOfferKeyResolver for domain through a recording
// client, and returns the row it produced.
func driveOfferDirectoryRead(t *testing.T, label, domain string) wbaJoinVector {
	t.Helper()
	rec := &harness.Recorder{}
	own := harness.OwnClient(t, harness.Target{}, harness.Recording(rec, emptyDirectory))
	_, err := resolvers.NewCachedOfferKeyResolver(resolvers.CachedOfferKeyResolverConfig{HTTP: own}).
		Resolve(context.Background(), domain)
	urls := rec.URLs()
	v := wbaJoinVector{Label: label, Domain: domain, Outcome: vectorio.Accepted}
	switch {
	case len(urls) > 1:
		t.Fatalf("%s: the read dialled %v, at most one request was expected", label, urls)
	case len(urls) == 1:
		u, perr := url.Parse(urls[0])
		if perr != nil {
			t.Fatalf("%s: parse the dialled URL %q: %v", label, urls[0], perr)
		}
		v.ExpectedHost = u.Host
	default:
		reason := helpers.RefusalReason(err)
		if reason == "" {
			t.Fatalf("%s: the read dialled nothing and failed with no refusal token: %v", label, err)
		}
		v.Outcome = vectorio.Outcome(reason)
	}
	return v
}

func buildWBAJoinCorpus(t *testing.T) wbaJoinCorpus {
	t.Helper()
	rows := []struct{ label, domain, want string }{
		{"plain-domain", "exchange.example", "accepted"},
		{"domain-with-port", "exchange.example:8443", "accepted"},
		{"bracketed-ipv6", "[::1]", "accepted"},
		{"bare-ipv6", "::1", "refused:malformed_url"},
		{"plaintext-origin", "http://exchange.example", "refused:scheme_refused"},
	}
	vectors := make([]wbaJoinVector, 0, len(rows))
	for _, r := range rows {
		v := driveOfferDirectoryRead(t, r.label, r.domain)
		if v.Outcome != r.want {
			t.Fatalf("%s: the read answered %s, want %s", r.label, v.Outcome, r.want)
		}
		vectors = append(vectors, v)
	}
	return wbaJoinCorpus{
		Note: "directory-read host corpus, produced by driving the sdk/go CachedOfferKeyResolver " +
			"through a recording client; go/py/ts all replay it and must match every row. outcome is " +
			"the read's decision: accepted rows dial https://expected_host, the domain as the offer " +
			"names it, its own port included; a domain that does not form a URL is " +
			"refused:malformed_url and one that names http is refused:scheme_refused; a refused row " +
			"dials nothing and its expected_host is empty",
		Vectors: vectors,
	}
}

// TestGenerateWBAJoinVector emits the directory-read corpus. It asserts the committed file
// is byte-identical to a fresh emit; a mismatch leaves a .got file beside the corpus
// (vectorio.Check).
func TestGenerateWBAJoinVector(t *testing.T) {
	t.Parallel()
	vectorio.Require(t, filepath.Join("testdata", "wba-join-vectors.json"), buildWBAJoinCorpus(t))
}
