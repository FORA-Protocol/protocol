package resolvers_test

// The ssrf-scheme corpus at a request URL, through the public API: the well-known key
// resolver's default client dials a URL of http or https and refuses any other scheme with
// scheme_refused before a dial, as the Python and TypeScript clients do. The emitter
// records the same allowlist at a redirect target (SSRFCheckRedirect).

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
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
			// Port 1 on loopback accepts no connection, so a scheme the client accepts fails
			// at the dial with no token, and a scheme it refuses fails before any dial. A row
			// whose URL names no port (file) is refused before a dial too.
			host := "127.0.0.1"
			if v.Port {
				host += ":1"
			}
			r := resolvers.NewWellKnownKeyResolver(v.Scheme+"://"+host+"/jwks.json", resolvers.WellKnownOptions{})
			_, err := r.Resolve(context.Background(), "kid")
			if got := vectorio.Outcome(helpers.RefusalReason(err)); got != v.Outcome {
				t.Fatalf("resolve err = %v (%s), want %s", err, got, v.Outcome)
			}
		})
	}
}
