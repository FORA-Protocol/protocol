package helpers_test

// What a verifier answers a refusal with, when the refusal reaches it wrapped: the
// Accept-Signature value (AcceptSignatureFor) and the error whose text is the message
// (AnswerFor). Both find a refusal anywhere in the error's chain, so a refusal that a
// caller wraps in an error of its own, a refusal with a token of its own included, is
// answered as the SDK's would be. The replays of the Signature-Agent corpus check the
// answer to each refused member as the verifier returns it, on a request and on a proof.

import (
	"fmt"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

// otherToken is the token of the refusal the cases wrap an SDK refusal in: invalid_host,
// a refusal of the SDK's own that names no member rule.
const otherToken = "invalid_host"

// otherPath is a Signature-Agent value that names a path other than the key directory's.
const otherPath = "https://agent.example/keys"

// underAnotherRefusal is err wrapped in a refusal with otherToken, the first token in
// its chain.
func underAnotherRefusal(err error) error {
	return &helpers.RefusalError{Reason: otherToken, Err: fmt.Errorf("refused: %w", err)}
}

// underServerError is err wrapped in an error of a server's own, which is no refusal.
func underServerError(err error) error {
	return fmt.Errorf("the server refused the call: %w", err)
}

// refusedMember is a request's refusal of a member that names otherPath.
func refusedMember() error {
	return fmt.Errorf("%w: %q names another path", helpers.ErrSignatureAgentNotKeyDirectory, otherPath)
}

// refusedProof is the delivery-proof verifier's refusal of a proof signed over a member
// that names otherPath, as the member is sent.
func refusedProof(t *testing.T) error {
	t.Helper()
	_, err := stack.KeyedMember(otherPath).VerifyProof(t, stack.HarnessProof(t))
	_ = stack.Refused(t, err, string(helpers.PoPBadSignatureAgent))
	return err
}

func TestAcceptSignatureFor_ReadsTheWholeChain(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		err    error
		accept string // "" when the refusal is answered with none
	}{
		"a member that names another URL":       {refusedMember(), helpers.AcceptSignature()},
		"a member that carries parameters":      {helpers.ErrSignatureAgentIgnored, helpers.AcceptSignature()},
		"a wrong tag":                           {helpers.ErrSignatureTag, helpers.AcceptSignature()},
		"an expired signature":                  {helpers.ErrExpired, ""},
		"a proof refused for its member":        {refusedProof(t), helpers.PoPAcceptSignature},
		"a proof whose signature does not hold": {&helpers.PoPError{Reason: helpers.PoPSignatureInvalid}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := underAnotherRefusal(tc.err)
			if got := helpers.RefusalReason(err); got != otherToken {
				t.Fatalf("the first token in the chain is %q, want %q", got, otherToken)
			}
			accept, ok := helpers.AcceptSignatureFor(err)
			if accept != tc.accept || ok != (tc.accept != "") {
				t.Errorf("AcceptSignatureFor = (%q, %v), want (%q, %v)", accept, ok, tc.accept, tc.accept != "")
			}
		})
	}
}

// TestAnswerFor_ReadsTheWholeChain: a member refusal under an error a server wraps it
// in, or under a refusal with another token, is answered without its rule, on a request
// and on a proof, and any refusal of no member rule is answered with itself.
func TestAnswerFor_ReadsTheWholeChain(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		err  error
		want error // nil when the answer is err itself
	}{
		"a member under a server's own error":   {underServerError(refusedMember()), helpers.ErrSignatureVerify},
		"a member under another refusal":        {underAnotherRefusal(refusedMember()), helpers.ErrSignatureVerify},
		"a proof whose signature does not hold": {&helpers.PoPError{Reason: helpers.PoPSignatureInvalid}, nil},
		"an expired request":                    {fmt.Errorf("%w: expires=1 now=2", helpers.ErrExpired), nil},
		"a wrong tag":                           {helpers.ErrSignatureTag, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			want := tc.want
			if want == nil {
				want = tc.err
			}
			if got := helpers.AnswerFor(tc.err); !isExactly(got, want) {
				t.Errorf("AnswerFor(%v) = %v, want %v", tc.err, got, want)
			}
		})
	}
	proof := refusedProof(t)
	for name, err := range map[string]error{
		"a proof refused for its member, under a server's own error": underServerError(proof),
		"a proof refused for its member, under another refusal":      underAnotherRefusal(proof),
	} {
		t.Run(name, func(t *testing.T) { requireCoarseProofAnswer(t, helpers.AnswerFor(err)) })
	}
}
