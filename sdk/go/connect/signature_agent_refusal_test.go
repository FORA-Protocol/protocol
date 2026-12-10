package connect_test

// A Signature-Agent value the signer refuses is a malformed call. The client
// refuses it locally and sends nothing; without signingRefused, which reads the
// signer's reason token, connect-go would report the call as a peer that never
// answered.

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
// value the signer rows of wba-signature-agent-vectors.json refuse through the
// client: each is CallMalformed with the row's reason token, and the server
// receives nothing. The corpus is the one list of signer cases.
func TestWithSignatureAgent_ARefusedValueIsMalformedAndNothingIsSent(t *testing.T) {
	refused := refusedSignerRows(t)
	if len(refused) == 0 {
		t.Fatal("the corpus has no refused signer row")
	}
	for _, r := range refused {
		t.Run(r.name, func(t *testing.T) {
			srv := harness.AnsweringPeer(t, harness.Bytes(nil).WithStatus(http.StatusInternalServerError))
			sig := newSigningFixture(t)
			client := foraconnect.NewCatalogClient(srv.URL, foraconnect.WithRootCAs(srv.Trust),
				foraconnect.WithSigner(sig.signer), foraconnect.WithSignatureAgent(r.configured))

			_, err := client.PushResources(context.Background(), stack.ValidPush())
			wantCallError(t, err, foraconnect.CallMalformed)
			_ = stack.Refused(t, err, r.token)
			if n := srv.Connections(); n != 0 {
				t.Errorf("the server accepted %d connection(s)", n)
			}
		})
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
