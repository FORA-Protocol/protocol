package resolvers_test

// Go replay of the directory-read corpus (wba-join-vectors.json).
//
// The emitter records what CachedOfferKeyResolver did for each row; this replay drives
// the same public resolver through a recording client, the surface the Python and
// TypeScript replays use, and holds it to the row: an accepted row dials the shared
// WBADirectoryURL builder applied to expected_host, and a refused row dials nothing and
// fails with ErrDirectoryUnavailable carrying the row's token.

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

type wbaJoinReplayVector struct {
	Label        string `json:"label"`
	Domain       string `json:"domain"`
	ExpectedHost string `json:"expected_host"`
	Outcome      string `json:"outcome"`
}

// requiredJoinLabels is the behavior the corpus MUST cover, stated here as the
// contract so a thinner corpus fails this suite and not only the drift gate. It is the
// one copy: the Python and TypeScript replays read the same file, so this suite is what
// fails for all three.
var requiredJoinLabels = []string{
	"plain-domain",     // the domain is dialled as it is
	"domain-with-port", // a domain carrying its own port keeps it
	"bracketed-ipv6",   // a bracketed literal is dialled as it is
	"bare-ipv6",        // a bare IPv6 literal does not form a URL
	"plaintext-origin", // a reference that names http is refused before a dial
}

// assertJoinOutcome holds the read for v to the row's outcome. An accepted row dials
// exactly https://expected_host and is refused for no reason of its own (the directory
// it reads lists no key, so the read ends in ErrUnknownKey). A refused row dials nothing
// and fails with ErrDirectoryUnavailable carrying the row's token.
func assertJoinOutcome(t *testing.T, v wbaJoinReplayVector, urls []string, err error) {
	t.Helper()
	if v.Outcome != vectorio.Accepted {
		if len(urls) != 0 {
			t.Fatalf("%s: the row is %s, so the read must dial nothing, but it dialled %v",
				v.Label, v.Outcome, urls)
		}
		if !errors.Is(err, resolvers.ErrDirectoryUnavailable) {
			t.Fatalf("%s: the read must fail with ErrDirectoryUnavailable, got %v", v.Label, err)
		}
		if got := vectorio.Outcome(helpers.RefusalReason(err)); got != v.Outcome {
			t.Fatalf("%s: the read refused as %s (%v), want %s", v.Label, got, err, v.Outcome)
		}
		return
	}
	if reason := helpers.RefusalReason(err); reason != "" {
		t.Fatalf("%s: the row is accepted, but the read was refused as %s: %v", v.Label, reason, err)
	}
	wantURL := resolvers.WBADirectoryURL("https", v.ExpectedHost)
	if len(urls) != 1 || urls[0] != wantURL {
		t.Fatalf("%s: the read dialled %v for domain=%q, but the oracle dials %q (URL %q)",
			v.Label, urls, v.Domain, v.ExpectedHost, wantURL)
	}
}

func TestCachedOfferKeyResolverReplaysJoinCorpus(t *testing.T) {
	t.Parallel()
	path := filepath.Join("testdata", "wba-join-vectors.json")
	var doc struct {
		Note    string                `json:"note"`
		Vectors []wbaJoinReplayVector `json:"vectors"`
	}
	if err := vectorio.Load(path, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Vectors) == 0 {
		t.Fatalf("%s carries no vectors — the replay would assert nothing", path)
	}

	labels := make(map[string]bool, len(doc.Vectors))
	for _, v := range doc.Vectors {
		labels[v.Label] = true
	}
	for _, want := range requiredJoinLabels {
		if !labels[want] {
			t.Errorf("corpus is missing required vector %q", want)
		}
	}

	for _, v := range doc.Vectors {
		t.Run(v.Label, func(t *testing.T) {
			t.Parallel()
			// A client that dials nothing: it records the URL of every request it is
			// asked to send and answers each one with an empty directory.
			var rec harness.Recorder
			client := harness.OwnClient(t, harness.Target{}, harness.Recording(&rec, emptyDirectory))
			resolve := resolvers.NewCachedOfferKeyResolver(resolvers.CachedOfferKeyResolverConfig{HTTP: client})

			_, err := resolve.Resolve(context.Background(), v.Domain)

			assertJoinOutcome(t, v, rec.URLs(), err)
		})
	}
}
