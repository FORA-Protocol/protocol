package connect_test

// A Signature-Agent value the signer refuses is a malformed call. The client
// refuses it locally and sends nothing; without the signingRefused entry for the
// signer's sentinel, connect-go would report the call as a peer that never answered.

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
// client: each is CallMalformed, and the server receives nothing. The corpus is the
// one list of signer cases; core's corpus replay holds each refusal to its token.
func TestWithSignatureAgent_ARefusedValueIsMalformedAndNothingIsSent(t *testing.T) {
	refused := refusedSignerValues(t)
	if len(refused) == 0 {
		t.Fatal("the corpus has no refused signer row")
	}
	for name, value := range refused {
		t.Run(name, func(t *testing.T) {
			srv := harness.AnsweringPeer(t, harness.Bytes(nil).WithStatus(http.StatusInternalServerError))
			sig := newSigningFixture(t)
			client := foraconnect.NewCatalogClient(srv.URL, foraconnect.WithRootCAs(srv.Trust),
				foraconnect.WithSigner(sig.signer), foraconnect.WithSignatureAgent(value))

			_, err := client.PushResources(context.Background(), stack.ValidPush())
			wantCallError(t, err, foraconnect.CallMalformed)
			if n := srv.Connections(); n != 0 {
				t.Errorf("the server accepted %d connection(s)", n)
			}
		})
	}
}

// refusedSignerValues maps each refused signer row of the Signature-Agent corpus to
// the value the signer was configured with.
func refusedSignerValues(t *testing.T) map[string]string {
	t.Helper()
	rows, err := vectorio.WBASigners(os.DirFS(filepath.Join("..", "helpers", "testdata")))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, r := range rows {
		token, err := vectorio.RefusalOf(r.Outcome)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			out[r.Name] = r.Configured
		}
	}
	return out
}
