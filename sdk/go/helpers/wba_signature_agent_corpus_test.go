package helpers_test

// Replays testdata/wba-signature-agent-vectors.json through the public verify
// faces, the way the Python and TypeScript ports will: every row's request is
// rebuilt from its columns alone, verified, and held to every column the corpus
// records: the key directory URL, origin and identity of an accepted row; the
// typed refusal and Accept-Signature of a refused one. It also holds the sentinel
// contract: the exported Signature-Agent errors match the refusals of their tokens.

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

func TestWBASignatureAgentCorpus_Replay(t *testing.T) {
	c := loadWBACorpus(t)
	if c.Draft != "draft-ietf-webbotauth-httpsig-protocol-01" {
		t.Fatalf("draft = %q", c.Draft)
	}
	for _, r := range c.Vectors {
		t.Run(r.Name, func(t *testing.T) { replayWBARow(t, r) })
	}
}

// TestWBASignatureAgentCorpus_EachSentinelMatchesItsRefusals holds the sentinel
// contract: every refused row, verifier and signer, matches through errors.Is the
// exported error of the token it records, and each of those five errors is matched
// by some row.
func TestWBASignatureAgentCorpus_EachSentinelMatchesItsRefusals(t *testing.T) {
	matched := map[string]bool{}
	hold := func(pointer, outcome string, err error) {
		token, perr := vectorio.RefusalOf(outcome)
		if perr != nil {
			t.Fatal(perr)
		}
		if token == "" {
			return
		}
		sentinel, ok := wbaSentinels[token]
		if !ok {
			t.Fatalf("%s: no exported error carries %q", pointer, token)
		}
		if !errors.Is(err, sentinel) {
			t.Errorf("%s: %v does not match %v", pointer, err, sentinel)
		}
		matched[token] = true
	}
	for _, r := range loadWBACorpus(t).Vectors {
		_, _, err := verifyWBARow(t, r)
		hold("wba-signature-agent.vectors#"+r.Name, r.Outcome, err)
	}
	signers, err := vectorio.WBASigners(os.DirFS("testdata"))
	if err != nil {
		t.Fatal(err)
	}
	sign := wbaSigningFaces(t)["SignRequest"]
	for _, r := range signers {
		_, err := sign(t, r.Configured)
		hold("wba-signature-agent.signer#"+r.Name, r.Outcome, err)
	}
	for token, sentinel := range wbaSentinels {
		if !matched[token] {
			t.Errorf("no refused row matched %v, the error of %s", sentinel, token)
		}
	}
}

// replayWBARow holds one row to every column the corpus records for it, through
// VerifyRequestResolved, and to its outcome through VerifyMultisigRequestResolved,
// which reads a request carrying one signature the same way.
func replayWBARow(t *testing.T, r helpers.WBASignatureAgentRow) {
	t.Helper()
	if !strings.Contains(r.SignatureInput, `;keyid="`+r.KeyID+`"`) {
		t.Errorf("signature_input %q does not declare keyid %q", r.SignatureInput, r.KeyID)
	}
	token, perr := vectorio.RefusalOf(r.Outcome)
	if perr != nil {
		t.Fatal(perr)
	}
	assertWBAMultisig(t, r, token)
	vr, resolvedIn, err := verifyWBARow(t, r)
	if token == "" {
		assertWBAAccepted(t, r, vr, err, resolvedIn)
		return
	}
	assertWBARefusal(t, r, token, err)
	if resolvedIn != "" {
		t.Errorf("a refused signature still resolved a key in %q", resolvedIn)
	}
}

// assertWBAMultisig verifies a row's request through VerifyMultisigRequestResolved
// and holds it to the row's token, or to the row's key directory.
func assertWBAMultisig(t *testing.T, r helpers.WBASignatureAgentRow, token string) {
	t.Helper()
	req, body := helpers.WBARowRequestForTest(t, r)
	verified, err := helpers.VerifyMultisigRequestResolved(context.Background(), req, body, wbaRowResolver(t, r),
		helpers.VerifyOptions{Now: time.Unix(r.Now, 0)})
	if token != "" {
		_ = stack.Refused(t, err, token)
		return
	}
	if err != nil {
		t.Fatalf("VerifyMultisigRequestResolved: %v", err)
	}
	if len(verified) != 1 || verified[0].KeyDirectory != r.ExpectedKeyDirectory {
		t.Errorf("VerifyMultisigRequestResolved verified %+v, want one signature naming %q",
			verified, r.ExpectedKeyDirectory)
	}
}

// assertWBAAccepted holds an accepted row to its key directory URL, origin and
// identity, and to the origin the resolver was handed.
func assertWBAAccepted(
	t *testing.T,
	r helpers.WBASignatureAgentRow,
	vr *helpers.VerifiedRequest,
	err error,
	resolvedIn string,
) {
	t.Helper()
	if err != nil {
		t.Fatalf("VerifyRequestResolved: %v", err)
	}
	identity, err := helpers.HostOf(vr.KeyDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if vr.KeyDirectory != r.ExpectedKeyDirectory || vr.SignatureAgent != r.ExpectedSignatureAgent ||
		identity != r.ExpectedIdentity {
		t.Errorf("verified (%q, %q, %q), want (%q, %q, %q)", vr.KeyDirectory, vr.SignatureAgent, identity,
			r.ExpectedKeyDirectory, r.ExpectedSignatureAgent, r.ExpectedIdentity)
	}
	if resolvedIn != r.ExpectedSignatureAgent {
		t.Errorf("the resolver was handed %q, want the directory origin %q", resolvedIn, r.ExpectedSignatureAgent)
	}
}

// assertWBARefusal holds a refusal to the recorded token and Accept-Signature.
func assertWBARefusal(t *testing.T, r helpers.WBASignatureAgentRow, token string, err error) {
	t.Helper()
	_ = stack.Refused(t, err, token)
	if accept, _ := helpers.AcceptSignatureFor(err); accept != r.ExpectedAcceptSignature {
		t.Errorf("Accept-Signature = %q, want %q", accept, r.ExpectedAcceptSignature)
	}
}
