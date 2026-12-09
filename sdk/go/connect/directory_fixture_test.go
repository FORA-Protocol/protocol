package connect_test

// The signed WBA directory the connect tests serve. It sits in a file that declares no
// test (ADR-003 rule 5).

import (
	"crypto/ed25519"
	"net/http"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// directoryPeer serves doc under its own media type, with a response signed by the
// key it lists for the authority it was fetched from, as WG-01 recommends; a reader
// does not check that signature.
func directoryPeer(
	t *testing.T, keyID string, priv ed25519.PrivateKey, doc proto.Message, now time.Time,
) *harness.Peer {
	t.Helper()
	body := harness.ProtoJSON(doc)
	signer, err := helpers.NewEd25519Signer(keyID, priv)
	if err != nil {
		t.Fatal(err)
	}
	directory := harness.NewPeer(t, harness.Named("agent"))
	directory.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sig, err := helpers.SignDirectoryResponse(r.Context(), r.Host, body, []helpers.Signer{signer},
			helpers.DirectoryResponseWindow{Created: now.Unix(), Expires: now.Add(time.Hour).Unix()})
		if err != nil {
			t.Errorf("sign directory response: %v", err)
		}
		sig.Apply(w.Header())
		w.Header().Set("Content-Type", resolvers.WBADirectoryMediaType)
		_, _ = w.Write(body)
	}))
	return directory
}
