package stack_test

// A Member signer signs over the member it carries, not over the one the SDK signer
// writes: a request or a delivery proof signed with it, carrying that member, verifies.
// Neither member here is the one the SDK signer writes, the well-known key directory URL
// in the dictionary form.

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// signedMembers are the members a Member signer is checked with: the bare origin in the
// dictionary form, and the legacy String form, which a verifier reads on a request or a
// proof that carries one signature.
func signedMembers() map[string]stack.Member {
	return map[string]stack.Member{
		"dictionary":    stack.KeyedMember(harness.AgentDirectory),
		"legacy String": {Lines: []string{`"` + harness.AgentDirectory + `"`}, Component: `"signature-agent"`},
	}
}

func TestMemberSignerSignsARequestOverItsMember(t *testing.T) {
	key := harness.Key(t, "member-request")
	signer, _ := stack.Signer(t, key)
	now := harness.NewClock(t).Now()
	body := []byte(`{}`)
	for name, member := range signedMembers() {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, vectorio.ExchangeURL,
				bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			if err := helpers.SignRequest(t.Context(), req, body, member.Signer(signer), helpers.SignOptions{
				Created: now.Unix(), Expires: now.Unix() + 60, SignatureAgent: harness.AgentDirectory,
			}); err != nil {
				t.Fatal(err)
			}
			if err := member.Apply(req.Header); err != nil {
				t.Fatal(err)
			}
			if _, err := helpers.VerifyRequest(req, body, key.Public, helpers.VerifyOptions{Now: now}); err != nil {
				t.Errorf("a request signed over the %s member and carrying it is refused: %v", name, err)
			}
		})
	}
}

func TestMemberSignerSignsAProofOverItsMember(t *testing.T) {
	for name, member := range signedMembers() {
		t.Run(name, func(t *testing.T) {
			if _, err := member.VerifyProof(t); err != nil {
				t.Errorf("a proof signed over the %s member and carrying it is refused: %v", name, err)
			}
		})
	}
}
