package resolvers_test

// The fetch-proof signer the content-leg tests and the trust-leg table share.

import (
	"context"
	"crypto/ed25519"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

// popSigner is the application-supplied ProofSigner seam. The SDK never holds a
// key; this is the caller composing one.
type popSigner struct {
	signer  helpers.Signer
	pub     ed25519.PublicKey
	created int64
	expires int64
	err     error
}

func (p popSigner) SignFetch(ctx context.Context, target string) (helpers.AgentBinding, error) {
	if p.err != nil {
		return helpers.AgentBinding{}, p.err
	}
	return helpers.SignAgentBinding(ctx, p.signer, p.pub, helpers.PoPOptions{
		URL: target, Created: p.created, Expires: p.expires, SignatureAgent: "https://agent.example",
	})
}

func newPopSigner(t *testing.T) popSigner {
	t.Helper()
	k := harness.Key(t, "pop-signer")
	signer, _ := stack.Signer(t, k)
	pub := k.Public
	now := harness.NewClock(t).Unix()
	return popSigner{signer: signer, pub: pub, created: now, expires: now + 30}
}
