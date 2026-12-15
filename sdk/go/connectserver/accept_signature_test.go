package connectserver_test

// A refusal for a missing component, or for a form the Web Bot Auth profile does
// not accept, answers 401 with an Accept-Signature field naming what the verifier
// requires (WG-01 §5.3), so a WBA library can add the components and sign again.
// A signature that is well formed but fails carries none. A refused Signature-Agent
// member is answered with the body of a signature that does not verify; only the error
// the observer receives carries the reason token of the rule that refused it.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraserver "github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/wbadir"
)

func TestReject_AcceptSignatureNamesWhatTheVerifierRequires(t *testing.T) {
	t.Parallel()
	f := newServerFixture(t)
	stranger := newStrangerFixture(t)
	p := newRejectProbe(t, f)
	for _, tc := range []struct {
		name       string
		sign       func(*http.Request) error
		wantAccept bool
	}{
		{"unsigned", nil, true},
		{"the v1.0.8 bare Signature-Agent", rewriteAgent(p.signAs(f.signer), harness.AgentDirectory), true},
		{"a key the verifier does not know", p.signAs(stranger.signer), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := p.post(t, tc.sign)
			assertAcceptSignature(t, resp, tc.wantAccept)
		})
	}
}

// TestReject_ASignatureAgentRefusalCarriesTheRowsToken replays every refused verifier
// row of wba-signature-agent-vectors.json through the server face. The rows' bytes are
// not sent: their window is fixed, and the server checks freshness against the wall
// clock. Each request is signed afresh by the SDK signer and then carries the row's
// member (WBAVerifierRow.Carry), so the server refuses it as the row records: the observer
// receives an error with the row's reason token and a text of its own, and the 401
// carries the row's Accept-Signature and the body of a signature that does not verify
// (badSignatureAnswer).
func TestReject_ASignatureAgentRefusalCarriesTheRowsToken(t *testing.T) {
	t.Parallel()
	f := newServerFixture(t)
	rows, err := vectorio.WBARefusals(os.DirFS(filepath.Join("..", "helpers", "testdata")))
	if err != nil {
		t.Fatal(err)
	}
	badSignature := badSignatureAnswer(t, f)
	for _, r := range rows {
		t.Run(r.Name, func(t *testing.T) {
			obs := &capturedReject{}
			p := newRejectProbe(t, f, foraserver.WithOnReject(obs.observe))
			resp := p.post(t, asRow(p.signAs(f.signer), r))
			assertAnsweredAsBadSignature(t, resp, badSignature, r.ExpectedAcceptSignature)
			token, err := vectorio.RefusalOf(r.Outcome)
			if err != nil {
				t.Fatal(err)
			}
			observed := obs.last()
			_ = stack.Refused(t, observed, token)
			if observed.Error() == badSignature["message"] {
				t.Errorf("the observer's error %q says no more than the answer", observed)
			}
		})
	}
}

// assertAnsweredAsBadSignature requires a 401 with the body badSignature and the
// Accept-Signature value accept.
func assertAnsweredAsBadSignature(t *testing.T, resp harness.Reply, badSignature map[string]any, accept string) {
	t.Helper()
	if resp.Status != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.Status)
	}
	if got := resp.Header.Get(helpers.AcceptSignatureHeader); got != accept {
		t.Errorf("Accept-Signature = %q, want %q", got, accept)
	}
	if got := answerIn(t, resp.Body); !reflect.DeepEqual(got, badSignature) {
		t.Errorf("answer = %v, want that of a signature that does not verify, %v", got, badSignature)
	}
}

// badSignatureAnswer is what the server face answers a request whose one fault is that
// its signature does not verify: a key other than f's signed it under f's keyid. The 401
// carries a message, the typed reason SIGNATURE_INVALID and no Accept-Signature.
func badSignatureAnswer(t *testing.T, f serverFixture) map[string]any {
	t.Helper()
	obs := &capturedReject{}
	p := newRejectProbe(t, f, foraserver.WithOnReject(obs.observe))
	resp := p.post(t, p.signAs(stack.SignerUnder(t, harness.Key(t, "stranger"), f.keyID)))
	if err := obs.last(); !errors.Is(err, helpers.ErrSignatureVerify) {
		t.Fatalf("refused with %v, want %v", err, helpers.ErrSignatureVerify)
	}
	assertAcceptSignature(t, resp, false)
	want := forav1.RequestAuthFailureReason_REQUEST_AUTH_FAILURE_REASON_SIGNATURE_INVALID
	if got := requestAuthReasonInBody(t, resp.Body); got != want {
		t.Fatalf("request_auth_failure = %v, want %v", got, want)
	}
	answer := answerIn(t, resp.Body)
	if message, _ := answer["message"].(string); message == "" {
		t.Fatalf("the answer %v carries no message", answer)
	}
	return answer
}

// requestAuthReasonInBody reads the typed reason of a refusal's answer body as a Go
// client does: the binary value of its one fora.v1.ErrorDetail entry, then
// helpers.Reason.
func requestAuthReasonInBody(t *testing.T, body []byte) forav1.RequestAuthFailureReason {
	t.Helper()
	var answer struct {
		Details []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"details"`
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		t.Fatalf("the answer is not a Connect error: %v", err)
	}
	if len(answer.Details) != 1 || answer.Details[0].Type != "fora.v1.ErrorDetail" {
		t.Fatalf("details = %+v, want one fora.v1.ErrorDetail", answer.Details)
	}
	raw, err := base64.RawStdEncoding.DecodeString(answer.Details[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	var detail forav1.ErrorDetail
	if err := proto.Unmarshal(raw, &detail); err != nil {
		t.Fatal(err)
	}
	reason, ok := helpers.Reason(&detail).(forav1.RequestAuthFailureReason)
	if !ok {
		t.Fatalf("reason = %v, want a RequestAuthFailureReason", helpers.Reason(&detail))
	}
	return reason
}

// rejectProbe posts signed requests to one DiscoverResources endpoint.
type rejectProbe struct {
	peer *harness.Peer
	body []byte
	now  int64
}

// newRejectProbe serves f behind the server face, with extra server options.
func newRejectProbe(t *testing.T, f serverFixture, extra ...foraserver.ServerOption) rejectProbe {
	t.Helper()
	// The server checks freshness against the wall clock, so the signatures are made at it.
	return rejectProbe{
		peer: serveHandler(t, f.origin, f.resolver, harness.NewReplayStore(), extra...),
		body: discoverBody(t), now: harness.Wall().Unix(),
	}
}

// signAs signs as signer with the SDK signer, naming harness.AgentDirectory.
func (p rejectProbe) signAs(signer helpers.Signer) func(*http.Request) error {
	return func(req *http.Request) error {
		return helpers.SignRequest(context.Background(), req, p.body, signer,
			helpers.SignOptions{Created: p.now, Expires: p.now + 60, SignatureAgent: harness.AgentDirectory})
	}
}

// post sends the probe's request, signed by sign unless it is nil, and reads the
// answer.
func (p rejectProbe) post(t *testing.T, sign func(*http.Request) error) harness.Reply {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, p.peer.URLFor(discoverProcedure),
		bytes.NewReader(p.body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if sign != nil {
		if err := sign(req); err != nil {
			t.Fatal(err)
		}
	}
	return p.peer.Do(t, req)
}

// assertAcceptSignature requires a 401 that carries the profile's Accept-Signature,
// or, for a refusal a re-signature cannot fix, none.
func assertAcceptSignature(t *testing.T, resp harness.Reply, wantAccept bool) {
	t.Helper()
	if resp.Status != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.Status)
	}
	got := resp.Header.Get(helpers.AcceptSignatureHeader)
	if wantAccept && got != helpers.AcceptSignature() {
		t.Errorf("Accept-Signature = %q, want %q", got, helpers.AcceptSignature())
	}
	if !wantAccept && got != "" {
		t.Errorf("Accept-Signature = %q on a refusal that a re-signature cannot fix", got)
	}
}

// wellKnownAgent is the key directory URL a WG-01 signer names.
var wellKnownAgent = wbadir.URL(harness.AgentDirectory)

// rewriteAgent signs with sign and then replaces the Signature-Agent field.
func rewriteAgent(sign func(*http.Request) error, value string) func(*http.Request) error {
	return func(req *http.Request) error {
		if err := sign(req); err != nil {
			return err
		}
		req.Header.Set(helpers.SignatureAgentHeader, value)
		return nil
	}
}

// asRow signs with sign and then carries the row r on the request.
func asRow(sign func(*http.Request) error, r vectorio.WBAVerifierRow) func(*http.Request) error {
	return func(req *http.Request) error {
		if err := sign(req); err != nil {
			return err
		}
		return r.Carry(req.Header)
	}
}

// originFormSigner signs a base as if its Signature-Agent member were the bare origin
// sig1="<harness.AgentDirectory>", the form SDK v1.2 and earlier sent and agents still
// send. helpers.SignRequest completes an origin to the well-known URL, so the test
// injects this Signer, a collaborator the public API takes: it signs the production
// base with that one member line set back to the origin, and rewriteAgent sends the
// member the same way.
type originFormSigner struct{ helpers.Signer }

func (s originFormSigner) Sign(ctx context.Context, base []byte) ([]byte, error) {
	const memberLine = `"signature-agent";key="sig1": `
	origin := bytes.Replace(base, []byte(memberLine+`"`+wellKnownAgent+`"`),
		[]byte(memberLine+`"`+harness.AgentDirectory+`"`), 1)
	if bytes.Equal(origin, base) {
		return nil, fmt.Errorf("the signature base carries no well-known member line:\n%s", base)
	}
	return s.Signer.Sign(ctx, origin)
}

// TestVerify_ReachesTheOriginWithTheKeyDirectory: a request naming the well-known
// key directory URL, and one naming the bare origin (the form agents still send,
// which a WG-01 verifier outside FORA would fetch as the key set), both reach the
// origin service through the adapter, and the handler reads the same verified origin
// and key directory URL from its context for each.
func TestVerify_ReachesTheOriginWithTheKeyDirectory(t *testing.T) {
	t.Parallel()
	f := newServerFixture(t)
	p := newRejectProbe(t, f)
	for form, sign := range map[string]func(*http.Request) error{
		"well-known URL": p.signAs(f.signer),
		"bare origin":    rewriteAgent(p.signAs(originFormSigner{f.signer}), `sig1="`+harness.AgentDirectory+`"`),
	} {
		if resp := p.post(t, sign); resp.Status != http.StatusOK {
			t.Errorf("%s: status = %d, want 200", form, resp.Status)
		}
	}
	calls := f.origin.verifiedCalls()
	if len(calls) != 2 {
		t.Fatalf("origin calls = %d, want 2", len(calls))
	}
	for i, vr := range calls {
		if vr.SignatureAgent != harness.AgentDirectory || vr.KeyDirectory != wellKnownAgent {
			t.Errorf("call %d verified (%q, %q), want (%q, %q)", i, vr.SignatureAgent, vr.KeyDirectory,
				harness.AgentDirectory, wellKnownAgent)
		}
	}
}
