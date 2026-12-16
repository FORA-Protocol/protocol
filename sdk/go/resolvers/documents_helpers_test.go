package resolvers_test

import (
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

const licenseText = "Licensed for retrieval-augmented answers, attribution required.\n"

type served struct {
	body        string
	contentType string // "" sends no Content-Type
	status      int
	// signed answers as a key directory: signed by every listed key a test
	// registered, under the profile's media type (stack.DirectorySigned).
	signed bool
}

// documentOrigin starts a peer that serves each path's document verbatim, and 404 for
// every other path.
func documentOrigin(t *testing.T, docs map[string]served) *harness.Peer {
	t.Helper()
	peer := harness.NewPeer(t)
	for path, doc := range docs {
		if doc.signed {
			peer.Route(path, stack.DirectoryAnswer(t, peer.Host, []byte(doc.body), stack.DirectorySigned, wbaAnchor))
			continue
		}
		answer := harness.Bytes([]byte(doc.body))
		if doc.contentType != "" {
			answer = answer.WithHeader("Content-Type", doc.contentType)
		} else {
			answer = answer.WithoutContentType()
		}
		if doc.status != 0 {
			answer = answer.WithStatus(doc.status)
		}
		peer.Route(path, answer)
	}
	return peer
}

// reading is the options a reader takes to reach the peer: its trust parameter set to the
// run's test CA, and nothing else.
func reading(p *harness.Peer) resolvers.ReadOptions { return resolvers.ReadOptions{RootCAs: p.Trust} }

const readerJWK = `{"kty":"OKP","crv":"Ed25519","use":"sig","alg":"EdDSA",` +
	`"x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","not_before":"2026-05-01T00:00:00Z",` +
	`"not_after":"2027-05-01T00:00:00Z"}`

func init() {
	// The private half of readerJWK, the RFC 8037 Appendix A test key.
	priv, _ := harness.KeyFromSeedBytes(harness.SeedBytes(vectorio.RFC8037SeedHex)).Pair()
	stack.RegisterDirectoryKey(priv)
}
