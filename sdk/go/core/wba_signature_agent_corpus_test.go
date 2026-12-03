package core_test

// Replays the signer section of the WG-01 Signature-Agent corpus
// (sdk/go/helpers/testdata/wba-signature-agent-vectors.json) through the real
// signing transport: a transport configured with each value sends the recorded
// Signature-Agent, which verifies as the recorded key directory, or it refuses the
// request with the recorded refusal and nothing reaches the base transport.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/recorder"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// wbaSignerRefusals binds each signer refusal token to the Go sentinel a caller
// matches it with.
var wbaSignerRefusals = map[string]error{
	"signature_agent_required":          helpers.ErrSignatureAgentRequired,
	"signature_agent_not_origin":        helpers.ErrSignatureAgentNotOrigin,
	"signature_agent_not_key_directory": helpers.ErrSignatureAgentNotKeyDirectory,
}

func TestSigningTransport_ReplaysTheWBASignerCorpus(t *testing.T) {
	t.Parallel()
	rows, err := vectorio.WBASigners(os.DirFS(filepath.Join("..", "helpers", "testdata")))
	if err != nil {
		t.Fatal(err)
	}
	signer, _, _, pub := vectorio.FreshSigner(t, vectorio.KeyUnder(vectorio.AgentKeyID), helpers.NewEd25519Signer)
	created := time.Now().Unix()
	resolver := helpers.NewStaticKeyResolver(map[string]ed25519.PublicKey{signer.KeyID(): pub})
	for _, r := range rows {
		t.Run(r.Name, func(t *testing.T) { replayWBASignerRow(t, signer, resolver, created, r) })
	}
}

// replayWBASignerRow signs through a transport configured with the row's value and
// holds what it sends, or its refusal, to the row.
func replayWBASignerRow(
	t *testing.T,
	signer helpers.Signer,
	resolver helpers.KeyResolver,
	created int64,
	r vectorio.WBASignerRow,
) {
	t.Helper()
	cap := &recorder.Transport{}
	tr := core.NewSigningTransport(signer, cap, core.WithSignatureAgent(r.Configured),
		core.WithWindow(fixedWindow(created, created+60)))
	err := roundTrip(tr, bodiedRequest(t, "/fora.v1.ExchangeService/DiscoverResources"))
	token, perr := vectorio.RefusalOf(r.Outcome)
	if perr != nil {
		t.Fatal(perr)
	}
	if token == "" {
		if err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
		sent := cap.Last()
		if sent == nil {
			t.Fatal("the request did not reach the base transport")
		}
		assertSentKeyDirectory(t, sent.Request, resolver, created, r)
		return
	}
	if want := wbaSignerRefusals[token]; want == nil || !errors.Is(err, want) {
		t.Fatalf("RoundTrip error = %v, want %q", err, r.Outcome)
	}
	if cap.Last() != nil {
		t.Error("a refused request reached the base transport")
	}
}

// roundTrip sends req through tr and closes any response body.
func roundTrip(tr http.RoundTripper, req *http.Request) error {
	resp, err := tr.RoundTrip(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	return err
}

// assertSentKeyDirectory holds the request the transport sent to the row's
// Signature-Agent, and verifies it as the row's key directory.
func assertSentKeyDirectory(
	t *testing.T,
	sent *http.Request,
	resolver helpers.KeyResolver,
	created int64,
	r vectorio.WBASignerRow,
) {
	t.Helper()
	if sent == nil {
		t.Fatal("the transport sent nothing")
	}
	if got := sent.Header.Get(helpers.SignatureAgentHeader); got != r.SignatureAgent {
		t.Fatalf("Signature-Agent = %q, want %q", got, r.SignatureAgent)
	}
	vr, err := helpers.VerifyRequestResolved(context.Background(), sent, []byte(`{"test":true}`),
		resolver, helpers.VerifyOptions{Now: time.Unix(created, 0)})
	if err != nil {
		t.Fatalf("the verifier refuses what the transport sent: %v", err)
	}
	if vr.KeyDirectory != r.ExpectedKeyDirectory {
		t.Errorf("KeyDirectory = %q, want %q", vr.KeyDirectory, r.ExpectedKeyDirectory)
	}
}
