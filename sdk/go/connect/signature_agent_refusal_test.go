package connect_test

// A Signature-Agent value the signer refuses is a malformed call, on every signed call: an
// RPC and a delivery fetch. The client refuses it locally and sends nothing; without
// signatureAgentRefused, which matches the signer's errors, connect-go would report an
// RPC as a peer that never answered, and the content tier a fetch as a proof it could not
// produce.

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// TestWithSignatureAgent_ARefusedValueIsMalformedAndNothingIsSent drives every
// value the signer rows of wba-signature-agent-vectors.json refuse through each signed
// face of the client: each is CallMalformed with the row's reason token, and the server
// receives nothing. The corpus is the one list of signer cases. On each face a client
// with a valid value reaches a server answered the same way, so no connection at such a
// server says the refusal stopped the call.
func TestWithSignatureAgent_ARefusedValueIsMalformedAndNothingIsSent(t *testing.T) {
	refused := refusedSignerRows(t)
	if len(refused) == 0 {
		t.Fatal("the corpus has no refused signer row")
	}
	for face, call := range signedFaces() {
		t.Run(face+"/a valid value is sent", func(t *testing.T) {
			srv := harness.AnsweringPeer(t, harness.Bytes(nil).WithStatus(http.StatusInternalServerError))
			_ = call(t, srv, harness.AgentDirectory)
			if srv.Connections() == 0 {
				t.Fatalf("a client with a valid Signature-Agent reached no server through %s", face)
			}
		})
		for _, r := range refused {
			t.Run(face+"/"+r.name, func(t *testing.T) {
				srv := harness.AnsweringPeer(t, harness.Bytes(nil).WithStatus(http.StatusInternalServerError))
				err := call(t, srv, r.configured)
				wantCallError(t, err, foraconnect.CallMalformed)
				_ = stack.Refused(t, err, r.token)
				if n := srv.Connections(); n != 0 {
					t.Errorf("the server accepted %d connection(s)", n)
				}
			})
		}
	}
}

// signedFace makes one signed call to srv through a client that signs as the test agent
// under the Signature-Agent value configured, and returns the call's error.
type signedFace func(t *testing.T, srv *harness.Peer, configured string) error

// signedFaces are the client's two kinds of signed call: an RPC signed by the signing
// transport, and a delivery fetch that presents a proof of possession.
func signedFaces() map[string]signedFace {
	return map[string]signedFace{
		"PushResources": func(t *testing.T, srv *harness.Peer, configured string) error {
			sig := newSigningFixture(t)
			client := foraconnect.NewCatalogClient(srv.URL, foraconnect.WithRootCAs(srv.Trust),
				foraconnect.WithSigner(sig.signer), foraconnect.WithSignatureAgent(configured))
			_, err := client.PushResources(context.Background(), stack.ValidPush())
			return err
		},
		"Fetch": func(t *testing.T, srv *harness.Peer, configured string) error {
			sig := newSigningFixture(t)
			client := sig.fetchClient(srv, foraconnect.WithSignatureAgent(configured))
			_, err := client.Fetch(context.Background(), srv.URL+"/doc")
			return err
		},
	}
}

// refusedSignerRow is a refused signer row of the Signature-Agent corpus: the
// value the signer was configured with and the token it refuses it for.
type refusedSignerRow struct{ name, configured, token string }

// refusedSignerRows returns the refused signer rows of the Signature-Agent corpus.
func refusedSignerRows(t *testing.T) []refusedSignerRow {
	t.Helper()
	rows, err := vectorio.WBASigners(os.DirFS(filepath.Join("..", "helpers", "testdata")))
	if err != nil {
		t.Fatal(err)
	}
	var out []refusedSignerRow
	for _, r := range rows {
		token, err := vectorio.RefusalOf(r.Outcome)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			out = append(out, refusedSignerRow{name: r.Name, configured: r.Configured, token: token})
		}
	}
	return out
}
