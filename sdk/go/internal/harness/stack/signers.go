package stack

import (
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

// Thumbprint returns the RFC 7638 thumbprint of the key's public half, the keyid an
// agent signs under when it is identified by its key.
func Thumbprint(tb testing.TB, k harness.KeyPair) string {
	tb.Helper()
	tp, err := helpers.Thumbprint(k.Public)
	if err != nil {
		tb.Fatalf("stack: thumbprint: %v", err)
	}
	return tp
}

// SignerUnder returns the signer over k that signs under keyID.
func SignerUnder(tb testing.TB, k harness.KeyPair, keyID string) helpers.Signer {
	tb.Helper()
	signer, err := helpers.NewEd25519Signer(keyID, k.Private)
	if err != nil {
		tb.Fatalf("stack: new signer: %v", err)
	}
	return signer
}

// Signer returns the signer over k that signs under k's thumbprint, and that keyid.
func Signer(tb testing.TB, k harness.KeyPair) (helpers.Signer, string) {
	tb.Helper()
	keyID := Thumbprint(tb, k)
	return SignerUnder(tb, k, keyID), keyID
}

// AgentSigner returns the signer of the fixture agent, under the agent's keyid.
func AgentSigner(tb testing.TB) helpers.Signer {
	tb.Helper()
	agent := harness.TheAgent(tb)
	return SignerUnder(tb, agent.Keys, agent.KeyID)
}
