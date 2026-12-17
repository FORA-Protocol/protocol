package helpers_test

// What a verifier answers a refusal with. AcceptSignatureFor finds a refusal it answers
// with Accept-Signature anywhere in the error's chain, so a refusal that a caller wraps
// in a refusal of its own, with a token of its own, is answered as the SDK's would be.

import (
	"errors"
	"fmt"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// otherToken is the token of the refusal the cases wrap an SDK refusal in: invalid_host,
// a refusal of the SDK's own that names no member rule.
const otherToken = "invalid_host"

// underAnotherRefusal is err wrapped in a refusal with otherToken, the first token in
// its chain.
func underAnotherRefusal(err error) error {
	return &helpers.RefusalError{Reason: otherToken, Err: fmt.Errorf("refused: %w", err)}
}

func TestAcceptSignatureFor_ReadsTheWholeChain(t *testing.T) {
	t.Parallel()
	member := fmt.Errorf("%w: %q names another path", helpers.ErrSignatureAgentNotKeyDirectory,
		"https://agent.example/keys")
	for name, tc := range map[string]struct {
		err        error
		wantAccept bool
	}{
		"a member that names another URL":  {member, true},
		"a member that carries parameters": {helpers.ErrSignatureAgentIgnored, true},
		"a wrong tag":                      {helpers.ErrSignatureTag, true},
		"an expired signature":             {helpers.ErrExpired, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := underAnotherRefusal(tc.err)
			if got := helpers.RefusalReason(err); got != otherToken {
				t.Fatalf("the first token in the chain is %q, want %q", got, otherToken)
			}
			if !errors.Is(err, tc.err) {
				t.Fatalf("%v does not carry %v", err, tc.err)
			}
			accept, ok := helpers.AcceptSignatureFor(err)
			if ok != tc.wantAccept {
				t.Fatalf("AcceptSignatureFor answered %v (%q), want %v", ok, accept, tc.wantAccept)
			}
			if ok && accept != helpers.AcceptSignature() {
				t.Errorf("Accept-Signature = %q, want %q", accept, helpers.AcceptSignature())
			}
		})
	}
}
