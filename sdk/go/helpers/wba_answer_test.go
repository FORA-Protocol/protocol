package helpers_test

// What a verifier answers a refusal with: the Accept-Signature value (AcceptSignatureFor)
// and the error whose text is the message (AnswerFor). Both find a refusal anywhere in the
// error's chain, so a refusal that a caller wraps in an error of its own, a refusal with a
// token of its own included, is answered as the SDK's would be. A refused Signature-Agent
// member is answered without the rule that refused it, on a request and on a proof.

import (
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/wbadir"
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

// TestAnswerFor_ARefusedMemberIsAnsweredWithoutItsRule: every member the Signature-Agent
// corpus refuses is answered without the rule that refused it. A request refused for it,
// verified as the replay verifies the row, is answered with ErrSignatureVerify; a delivery
// proof signed over it is answered with the proof's own refusal without its cause.
func TestAnswerFor_ARefusedMemberIsAnsweredWithoutItsRule(t *testing.T) {
	rows, err := vectorio.WBARefusals(os.DirFS("testdata"))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		t.Run(r.Name, func(t *testing.T) {
			_, _, err := verifyWBARow(t, r)
			if !wbadir.MemberRule(err) {
				t.Fatalf("the row's request is refused with %v, which no member rule refused", err)
			}
			if answer := helpers.AnswerFor(err); !isExactly(answer, helpers.ErrSignatureVerify) {
				t.Errorf("a request refused with %v is answered with %v, want %v", err, answer,
					helpers.ErrSignatureVerify)
			}
			member, err := stack.MemberOf(r)
			if err != nil {
				t.Fatal(err)
			}
			_, err = member.VerifyProof(t, stack.HarnessProof(t))
			if !wbadir.MemberRule(err) {
				t.Fatalf("the row's proof is refused with %v, which no member rule refused", err)
			}
			requireCoarseProofAnswer(t, helpers.AnswerFor(err))
		})
	}
}

// requireCoarseProofAnswer requires answer to be a delivery proof's refusal for its member
// without its cause: bad_signature_agent with PoPAcceptSignature, and no member error.
func requireCoarseProofAnswer(t *testing.T, answer error) {
	t.Helper()
	want := (&helpers.PoPError{Reason: helpers.PoPBadSignatureAgent}).Error()
	if answer.Error() != want || wbadir.MemberRule(answer) {
		t.Errorf("a proof refused for its member is answered with %v, want %q and no member error", answer, want)
	}
	_ = stack.Refused(t, answer, string(helpers.PoPBadSignatureAgent))
	var perr *helpers.PoPError
	if !errors.As(answer, &perr) || perr.Err != nil || perr.AcceptSignature != helpers.PoPAcceptSignature {
		t.Errorf("the answer %#v is not a PoPError with no cause and %s", perr, helpers.PoPAcceptSignature)
	}
}

// TestAnswerFor_ReadsTheWholeChain: a member refusal under an error a server wraps it in,
// or under a refusal with another token, is answered without its rule, and any refusal of
// no member rule is answered with itself.
func TestAnswerFor_ReadsTheWholeChain(t *testing.T) {
	t.Parallel()
	member := fmt.Errorf("%w: %q names another path", helpers.ErrSignatureAgentNotKeyDirectory,
		"https://agent.example/keys")
	for name, tc := range map[string]struct {
		err  error
		want error // nil when the answer is err itself
	}{
		"a member under a server's own error": {
			fmt.Errorf("the server refused the call: %w", member), helpers.ErrSignatureVerify,
		},
		"a member under another refusal":        {underAnotherRefusal(member), helpers.ErrSignatureVerify},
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
}

// isExactly reports whether got is want, or wraps it, with want's text and nothing more: an
// answer that wrapped want under a text of its own would still say what want withholds.
func isExactly(got, want error) bool {
	return errors.Is(got, want) && got.Error() == want.Error()
}
