package resolvers_test

// Go replay of the fetcher-level host+port corpus (wba-join-vectors.json).
//
// The emitter records what NewWBADirectoryFetcher did for each row; this replay drives
// the same public fetcher through a recording transport, the surface the Python and
// TypeScript replays use, and holds it to the row: an accepted row dials the shared
// WBADirectoryURL builder applied to expected_host, and a refused row dials nothing and
// fails with ErrDirectoryUnavailable carrying the row's token.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/recorder"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

type wbaJoinReplayVector struct {
	Label        string `json:"label"`
	Domain       string `json:"domain"`
	Port         string `json:"port"`
	ExpectedHost string `json:"expected_host"`
	Outcome      string `json:"outcome"`
}

// requiredJoinLabels is the behavior the corpus MUST cover, stated here as the
// contract so a thinner corpus fails this suite and not only the drift gate. It is the
// one copy: the Python and TypeScript replays read the same file, so this suite is what
// fails for all three.
var requiredJoinLabels = []string{
	"empty-port",                    // the domain is dialled as it is
	"plain-domain",                  // a port other than 443 is refused
	"default-port",                  // "443", https's default, is accepted and adds nothing
	"domain-with-port-default-port", // so a domain carrying its own port keeps it
	"bare-ipv6",                     // a port other than 443 is refused, for an IPv6 literal too
	"bracketed-ipv6",                // and for a bracketed one
	"domain-with-port",              // and for a domain that carries its own port
	"empty-port-bare-ipv6",          // a bare IPv6 literal does not form a URL
}

// emptyDirectory answers every request with an empty directory.
var emptyDirectory = recorder.Reply(http.StatusOK,
	http.Header{"Content-Type": {resolvers.WBADirectoryMediaType}}, `{"keys":[]}`)

// assertJoinOutcome holds the fetch for v to the row's outcome. An accepted row
// dials exactly https://expected_host and decodes the directory. A refused row dials
// nothing and fails with ErrDirectoryUnavailable carrying the row's token.
func assertJoinOutcome(t *testing.T, v wbaJoinReplayVector, urls []string, decoded bool, err error) {
	t.Helper()
	if v.Outcome != "accepted" {
		if len(urls) != 0 {
			t.Fatalf("%s: the row is %s, so the fetch must dial nothing, but it dialled %v",
				v.Label, v.Outcome, urls)
		}
		if !errors.Is(err, resolvers.ErrDirectoryUnavailable) {
			t.Fatalf("%s: the fetch must fail with ErrDirectoryUnavailable, got %v", v.Label, err)
		}
		if got := "refused:" + helpers.RefusalReason(err); got != v.Outcome {
			t.Fatalf("%s: the fetch refused as %s (%v), want %s", v.Label, got, err, v.Outcome)
		}
		return
	}
	if err != nil {
		t.Fatalf("%s: the row is accepted, but the fetch failed: %v", v.Label, err)
	}
	if !decoded {
		t.Fatalf("%s: fetch returned no directory", v.Label)
	}
	wantURL := resolvers.WBADirectoryURL("https", v.ExpectedHost)
	if len(urls) != 1 || urls[0] != wantURL {
		t.Fatalf("%s: the fetcher dialled %v for domain=%q port=%q, but the oracle dials %q (URL %q)",
			v.Label, urls, v.Domain, v.Port, v.ExpectedHost, wantURL)
	}
}

func TestWBADirectoryFetcherReplaysJoinCorpus(t *testing.T) {
	t.Parallel()
	path := filepath.Join("testdata", "wba-join-vectors.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var doc struct {
		Note    string                `json:"note"`
		Vectors []wbaJoinReplayVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse %s: %v", path, err)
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
			rec := &recorder.Transport{Answer: emptyDirectory}
			fetch := resolvers.NewWBADirectoryFetcher(&http.Client{Transport: rec}, "https", v.Port)

			got, err := fetch(context.Background(), v.Domain)

			assertJoinOutcome(t, v, rec.URLs(), got != nil, err)
		})
	}
}
