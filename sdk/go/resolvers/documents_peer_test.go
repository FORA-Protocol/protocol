package resolvers_test

// The key-directory reads against a live peer on the peer network, through the client
// each read builds when the caller supplies none: the guarded client, with the address
// pin and the https-only check in place, trusting the run's test CA and nothing else.

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// TestPeerKeyDirectoryReadRefusesAnUnparseableLocation: a key directory answered with
// a 302 whose Location does not parse is refused as malformed_url, wrapped with
// ErrDirectoryUnavailable, by both of the package's key-directory reads: ReadWBADirectory,
// and NewWBADirectoryFetcher, whose read WBAKeyResolver shares. The client each builds
// refuses the answer before the read sees its status, and nothing is fetched from the
// Location: the peer receives only the directory request.
func TestPeerKeyDirectoryReadRefusesAnUnparseableLocation(t *testing.T) {
	for name, read := range map[string]func(context.Context, *harness.Peer) error{
		"ReadWBADirectory": func(ctx context.Context, p *harness.Peer) error {
			_, err := resolvers.ReadWBADirectory(ctx, p.Host, resolvers.ReadOptions{RootCAs: p.Trust})
			return err
		},
		"NewWBADirectoryFetcher": func(ctx context.Context, p *harness.Peer) error {
			fetch := resolvers.NewWBADirectoryFetcher(nil, "", "", resolvers.WBADirectoryFetcherOptions{RootCAs: p.Trust})
			_, err := fetch(ctx, p.Host)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			peer := harness.NewPeer(t)
			peer.Answer(harness.Bytes(nil).WithStatus(http.StatusFound).WithHeader("Location", "http://[::1"))
			err := read(t.Context(), peer)
			if got := peer.Only(t).Path; got != resolvers.WBADirectoryPath {
				t.Fatalf("the peer received %s, want the key directory %s", got, resolvers.WBADirectoryPath)
			}
			if reason := helpers.RefusalReason(err); reason != "malformed_url" ||
				!errors.Is(err, resolvers.ErrDirectoryUnavailable) {
				t.Fatalf("err = %v (reason %q), want malformed_url wrapped with ErrDirectoryUnavailable", err, reason)
			}
		})
	}
}
