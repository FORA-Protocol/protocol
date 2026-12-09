package helpers_test

// Replays the signer list of testdata/wba-signature-agent-vectors.json through the
// helpers signing faces: SignRequest, AppendSignature on an unsigned request, and
// SignAgentBinding. Each face, given a row's value, writes the row's
// Signature-Agent, or refuses with the row's reason token. core's replay drives the
// same rows through the signing transport, and connect's through the client.

import (
	"os"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

func TestWBASignerCorpus_EverySigningFaceWritesOrRefusesAsTheRow(t *testing.T) {
	rows, err := vectorio.WBASigners(os.DirFS("testdata"))
	if err != nil {
		t.Fatal(err)
	}
	faces := wbaSigningFaces(t)
	for _, r := range rows {
		for name, sign := range faces {
			t.Run(r.Name+"/"+name, func(t *testing.T) { replayWBASignerRow(t, sign, r) })
		}
	}
}

// replayWBASignerRow signs through sign with the row's value and holds the
// Signature-Agent it writes, or its refusal, to the row.
func replayWBASignerRow(t *testing.T, sign wbaSigningFace, r vectorio.WBASignerRow) {
	t.Helper()
	token, err := vectorio.RefusalOf(r.Outcome)
	if err != nil {
		t.Fatal(err)
	}
	written, err := sign(t, r.Configured)
	if token != "" {
		_ = stack.Refused(t, err, token)
		return
	}
	if err != nil {
		t.Fatalf("refuses %q: %v", r.Configured, err)
	}
	if written != r.SignatureAgent {
		t.Errorf("Signature-Agent = %q, want %q", written, r.SignatureAgent)
	}
}
