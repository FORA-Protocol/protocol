package connect_test

// A Signature-Agent value the signer refuses is a malformed call. The client
// refuses it locally and sends nothing; without the signingRefused entry for the
// signer's sentinel, connect-go would report the call as a peer that never answered.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// requireMalformed requires err to be a call the client refused as malformed
// before sending, and returns it.
func requireMalformed(t *testing.T, err error) *foraconnect.CallError {
	t.Helper()
	var cerr *foraconnect.CallError
	if !errors.As(err, &cerr) || cerr.Kind != foraconnect.CallMalformed {
		t.Fatalf("error = %v, want CallMalformed", err)
	}
	return cerr
}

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
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				w.WriteHeader(http.StatusInternalServerError)
			}))
			t.Cleanup(srv.Close)
			sig := newSigningFixture(t)
			client := foraconnect.NewCatalogClient(srv.URL,
				foraconnect.WithSigner(sig.signer), foraconnect.WithSignatureAgent(value))

			_, err := client.PushResources(context.Background(), validPush())
			_ = requireMalformed(t, err)
			if n := hits.Load(); n != 0 {
				t.Errorf("the server received %d request(s)", n)
			}
		})
	}
}

// refusedSignerValues maps each refused signer row of the Signature-Agent corpus to
// the value the signer was configured with.
func refusedSignerValues(t *testing.T) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "helpers", "testdata", "wba-signature-agent-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Signer []struct {
			Name       string `json:"name"`
			Configured string `json:"configured"`
			Outcome    string `json:"outcome"`
		} `json:"signer"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, r := range doc.Signer {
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
