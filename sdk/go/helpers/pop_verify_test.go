package helpers_test

import (
	"context"
	"errors"
	"net/http"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/wbadir"
)

// popHeaders writes a vector's request headers: the presented key and, when the
// vector carries them, the three signature headers.
func popHeaders(v popVector) http.Header {
	h := http.Header{}
	h.Set(helpers.AgentKeyHeader, v.PresentedKeyB64URL)
	for name, value := range map[string]string{
		helpers.SignatureAgentHeader: v.SignatureAgent, "Signature-Input": v.SignatureInput, "Signature": v.Signature,
	} {
		if value != "" {
			h.Set(name, value)
		}
	}
	return h
}

// TestVerifyAgentBinding_ReplaysSharedVectors replays every pop vector through the
// verify face and requires the recorded outcome, read through RefusalReason from the
// *RefusalError, the recorded Accept-Signature, read from the *PoPError it wraps, and
// the recorded member rule's token, read through RefusalReason from the PoPError's Err.
func TestVerifyAgentBinding_ReplaysSharedVectors(t *testing.T) {
	for _, v := range loadPopVectors(t) {
		t.Run(vectorio.PopPointer(v.Name), func(t *testing.T) {
			got, err := helpers.VerifyAgentBinding(v.Method, v.URL, popHeaders(v), v.AgentID,
				helpers.PoPVerifyOptions{Now: time.Unix(v.NowUnix, 0)})
			if outcome := helpers.CorpusOutcomeForTest(t, vectorio.PopPointer(v.Name), err); outcome != v.Outcome {
				t.Fatalf("outcome = %q, want %q (err=%v)", outcome, v.Outcome, err)
			}
			if err == nil {
				requireVerifiedBinding(t, got, v)
				return
			}
			perr := requireAcceptSignature(t, err, v.ExpectedAcceptSignature)
			if got := helpers.PopMemberRefusalForTest(perr); got != v.ExpectedMemberRefusal {
				t.Errorf("member rule = %q, want %q", got, v.ExpectedMemberRefusal)
			}
		})
	}
}

func requireVerifiedBinding(t *testing.T, got *helpers.VerifiedAgentBinding, v popVector) {
	t.Helper()
	if got.SignatureAgent != "https://agent.example" || got.KeyID != v.AgentID ||
		got.KeyDirectory != v.ExpectedKeyDirectory {
		t.Errorf("verified = %+v, want key directory %q", got, v.ExpectedKeyDirectory)
	}
}

// requireAcceptSignature requires err to be a *helpers.PoPError whose Accept-Signature
// is want, which AcceptSignatureFor answers err with too, or answers none when want is
// empty, and returns the PoPError.
func requireAcceptSignature(t *testing.T, err error, want string) *helpers.PoPError {
	t.Helper()
	var perr *helpers.PoPError
	if !errors.As(err, &perr) {
		t.Fatalf("err = %v, want a PoPError", err)
	}
	if perr.AcceptSignature != want {
		t.Errorf("Accept-Signature = %q, want %q", perr.AcceptSignature, want)
	}
	if got, ok := helpers.AcceptSignatureFor(err); got != want || ok != (want != "") {
		t.Errorf("AcceptSignatureFor = (%q, %v), want (%q, %v)", got, ok, want, want != "")
	}
	return perr
}

// TestVerifyAgentBinding_RefusesEachMemberAsBadSignatureAgentAndKeepsItsToken: a
// proof's Signature-Agent member is read by the reader a request signature's is, so
// each member wba-signature-agent-vectors.json refuses on a request is refused on a
// proof, as bad_signature_agent with PoPAcceptSignature, and the refusal's cause, the
// PoPError's Err, carries the token the corpus records for that member. A verifier
// answers it with the proof's own refusal without that cause (helpers.AnswerFor). Each proof is
// signed afresh with the key and the options of the corpus's valid proof, over the row's
// member as the row sends it (stack.MemberOf, stack.Member.VerifyProof).
func TestVerifyAgentBinding_RefusesEachMemberAsBadSignatureAgentAndKeepsItsToken(t *testing.T) {
	rows, err := vectorio.WBARefusals(os.DirFS("testdata"))
	if err != nil {
		t.Fatal(err)
	}
	v := validPopVector(t)
	proof := stack.Proof{
		Key: harness.KeyFromSeed(t, v.SignerSeedHex), AgentID: v.AgentID,
		Options: helpers.PoPOptions{
			URL: v.URL, Method: v.Method, Created: v.NowUnix, Expires: v.NowUnix + 60, Nonce: v.Nonce,
		},
		Now: time.Unix(v.NowUnix, 0),
	}
	if _, err := stack.KeyedMember(wbadir.URL(harness.AgentDirectory)).VerifyProof(t, proof); err != nil {
		t.Fatalf("a proof signed with the valid proof's key over the member the SDK writes is refused: %v", err)
	}
	for _, r := range rows {
		t.Run(r.Name, func(t *testing.T) {
			token, err := vectorio.RefusalOf(r.Outcome)
			if err != nil {
				t.Fatal(err)
			}
			member, err := stack.MemberOf(r)
			if err != nil {
				t.Fatal(err)
			}
			_, err = member.VerifyProof(t, proof)
			_ = stack.Refused(t, err, string(helpers.PoPBadSignatureAgent))
			perr := requireAcceptSignature(t, err, helpers.PoPAcceptSignature)
			_ = stack.Refused(t, perr.Err, token)
			if rule := stack.SignatureAgentErrors()[token]; !errors.Is(err, rule) {
				t.Errorf("the proof's refusal %v does not match %v, its member's error, through errors.Is", err, rule)
			}
			requireCoarseProofAnswer(t, helpers.AnswerFor(err))
		})
	}
}

// TestVerifyAgentBinding_RoundTripsTheSignerAndBindsTheURL signs a proof for a
// percent-encoded URL with any method, verifies it, and refuses it against another
// URL, another method and another agent.
func TestVerifyAgentBinding_RoundTripsTheSignerAndBindsTheURL(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v := validPopVector(t)
		signer, pub := signerFor(t, v.SignerSeedHex, v.AgentID)
		url := "https://cdn.example/a%2Fb/doc?agent_id=" + v.AgentID
		created := harness.Wall().Unix()
		b, err := helpers.SignAgentBinding(context.Background(), signer, pub, helpers.PoPOptions{
			URL: url, Created: created, Expires: created + 60, Method: http.MethodHead,
			SignatureAgent: "https://agent.example", Nonce: v.Nonce,
		})
		if err != nil {
			t.Fatal(err)
		}
		h := http.Header{}
		b.Apply(h)
		if _, err := helpers.VerifyAgentBinding(
			http.MethodHead,
			url,
			h,
			v.AgentID,
			helpers.PoPVerifyOptions{},
		); err != nil {
			t.Fatalf("the signer's own proof: %v", err)
		}
		for name, tc := range map[string]struct{ method, url, agent string }{
			"another URL":    {http.MethodHead, url + "&x=1", v.AgentID},
			"another method": {http.MethodGet, url, v.AgentID},
			"another agent":  {http.MethodHead, url, "someone-else"},
		} {
			if _, err := helpers.VerifyAgentBinding(
				tc.method,
				tc.url,
				h,
				tc.agent,
				helpers.PoPVerifyOptions{},
			); err == nil {
				t.Errorf("%s: a proof verified that should not", name)
			}
		}
	})
}
