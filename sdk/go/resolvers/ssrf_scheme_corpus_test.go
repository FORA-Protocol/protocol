package resolvers_test

// The ssrf-scheme corpus at a request URL, through the public API: the well-known key
// resolver's default client dials a URL of http or https and refuses any other scheme with
// scheme_refused before a dial, as the Python and TypeScript clients do. The emitter
// records the same allowlist at a redirect target (SSRFCheckRedirect).
//
// Each row's URL names a peer on the peer network, which counts the connections it
// accepts, and the resolver trusts the run's test CA through RootCAs. An accepted row must
// reach the peer, and a refused row must not. The peer serves no key, so an accepted read
// still fails, with no token.

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

func TestSSRFSchemeCorpusAtTheRequestURL(t *testing.T) {
	var doc struct {
		Vectors []struct {
			Name    string `json:"name"`
			Scheme  string `json:"scheme"`
			Port    bool   `json:"port"`
			Outcome string `json:"outcome"`
		} `json:"vectors"`
	}
	if err := vectorio.Load(filepath.Join("testdata", "ssrf-scheme-vectors.json"), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Vectors) == 0 {
		t.Fatal("the scheme corpus has no row")
	}
	for _, v := range doc.Vectors {
		t.Run(vectorio.Pointer("ssrf-scheme", v.Name), func(t *testing.T) {
			// A row whose URL names no port (file) keeps the bare host, so it names no
			// origin, and it is refused before any dial all the same.
			origin := harness.NewPeer(t)
			host := "127.0.0.1"
			if v.Port {
				host = origin.Host
			}
			r := resolvers.NewWellKnownKeyResolver(v.Scheme+"://"+host+"/jwks.json",
				resolvers.WellKnownOptions{RootCAs: origin.Trust})
			_, err := r.Resolve(context.Background(), "kid")
			if got := vectorio.Outcome(helpers.RefusalReason(err)); got != v.Outcome {
				t.Fatalf("resolve err = %v (%s), want %s", err, got, v.Outcome)
			}
			dialled := origin.Connections() > 0
			if want := v.Outcome == vectorio.Accepted; dialled != want {
				t.Fatalf("the origin accepted %d connections; want a dial %t (resolve err = %v)",
					origin.Connections(), want, err)
			}
		})
	}
}
