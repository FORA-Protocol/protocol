package connectserver_test

// A refusal for a missing component, or for a form the Web Bot Auth profile does
// not accept, answers 401 with an Accept-Signature field naming what the verifier
// requires (WG-01 §5.3), so a WBA library can add the components and sign again.
// A signature that is well formed but fails carries none.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/wbadir"
)

func TestReject_AcceptSignatureNamesWhatTheVerifierRequires(t *testing.T) {
	t.Parallel()
	f := newServerFixture(t)
	stranger := newServerFixture(t)
	p := newRejectProbe(t, f)
	for _, tc := range []struct {
		name       string
		sign       func(*http.Request) error
		wantAccept bool
	}{
		{"unsigned", nil, true},
		{"the v1.0.8 bare Signature-Agent", rewriteAgent(p.signAs(f.signer), "https://agent.example"), true},
		{"a key the verifier does not know", p.signAs(stranger.signer), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := p.post(t, tc.sign)
			assertAcceptSignature(t, resp, tc.wantAccept)
		})
	}
}

// TestReject_TheMessageNamesTheSignatureAgentRule: under WG-01 a covered member
// that carries a parameter is ignored, which leaves the signature naming no
// directory, and a URL other than the well-known key directory is refused. Both
// are fixable by signing again, so both carry the same Accept-Signature, which
// cannot say which rule refused the member; the 401 message names it. The member
// is rewritten after signing, and the member rule runs before the Ed25519 check.
func TestReject_TheMessageNamesTheSignatureAgentRule(t *testing.T) {
	t.Parallel()
	f := newServerFixture(t)
	p := newRejectProbe(t, f)
	for _, tc := range []struct{ name, member, rule string }{
		{
			"a member carrying a parameter", `sig1="` + wellKnownAgent + `";type=directory`,
			helpers.ErrSignatureAgentIgnored.Error(),
		},
		{
			"a key set at another path", `sig1="https://agent.example/jwks.json"`,
			helpers.ErrSignatureAgentNotKeyDirectory.Error(),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := p.post(t, rewriteAgent(p.signAs(f.signer), tc.member))
			assertAcceptSignature(t, resp, true)
			var body struct {
				Message string `json:"message"`
			}
			if err := json.Unmarshal(resp.body, &body); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(body.Message, tc.rule) {
				t.Errorf("401 message = %q, want the rule %q", body.Message, tc.rule)
			}
		})
	}
}

// rejectProbe posts signed requests to one DiscoverResources endpoint.
type rejectProbe struct {
	url  string
	body []byte
	now  int64
}

func newRejectProbe(t *testing.T, f serverFixture) rejectProbe {
	t.Helper()
	srv := f.serve(t, newCountingReplayStore())
	return rejectProbe{
		url:  srv.URL + "/fora.v1.ExchangeService/DiscoverResources",
		body: []byte(`{}`),
		now:  time.Now().Unix(),
	}
}

// signAs signs as signer with the SDK signer, naming https://agent.example.
func (p rejectProbe) signAs(signer helpers.Signer) func(*http.Request) error {
	return func(req *http.Request) error {
		return helpers.SignRequest(context.Background(), req, p.body, signer,
			helpers.SignOptions{Created: p.now, Expires: p.now + 60, SignatureAgent: "https://agent.example"})
	}
}

// probeResponse is what a test reads from the server's answer.
type probeResponse struct {
	status int
	accept string
	body   []byte
}

// post sends the probe's request, signed by sign unless it is nil, and reads the
// answer.
func (p rejectProbe) post(t *testing.T, sign func(*http.Request) error) probeResponse {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, p.url, bytes.NewReader(p.body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if sign != nil {
		if err := sign(req); err != nil {
			t.Fatal(err)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return probeResponse{status: resp.StatusCode, accept: resp.Header.Get(helpers.AcceptSignatureHeader), body: body}
}

// assertAcceptSignature requires a 401 that carries the profile's Accept-Signature,
// or, for a refusal a re-signature cannot fix, none.
func assertAcceptSignature(t *testing.T, resp probeResponse, wantAccept bool) {
	t.Helper()
	if resp.status != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.status)
	}
	got := resp.accept
	if wantAccept && got != helpers.AcceptSignature(false) {
		t.Errorf("Accept-Signature = %q, want %q", got, helpers.AcceptSignature(false))
	}
	if !wantAccept && got != "" {
		t.Errorf("Accept-Signature = %q on a refusal that a re-signature cannot fix", got)
	}
}

// wellKnownAgent is the key directory URL a WG-01 signer names.
var wellKnownAgent = wbadir.URL("https://agent.example")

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

// originFormSigner signs a base as if its Signature-Agent member were the bare origin
// sig1="https://agent.example", the form SDK v1.2 and earlier sent and agents still
// send. helpers.SignRequest completes an origin to the well-known URL, so the test
// injects this Signer, a collaborator the public API takes: it signs the production
// base with that one member line set back to the origin, and the test sends the
// member the same way.
type originFormSigner struct{ helpers.Signer }

func (s originFormSigner) Sign(ctx context.Context, base []byte) ([]byte, error) {
	const memberLine = `"signature-agent";key="sig1": `
	origin := bytes.Replace(base, []byte(memberLine+`"`+wellKnownAgent+`"`),
		[]byte(memberLine+`"https://agent.example"`), 1)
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
	// Each signature carries its own nonce, or the second would be refused as a
	// replay of the first.
	sign := func(signer helpers.Signer, member, nonce string) func(*http.Request) error {
		return func(req *http.Request) error {
			opts := helpers.SignOptions{Created: p.now, Expires: p.now + 60, SignatureAgent: wellKnownAgent, Nonce: nonce}
			if err := helpers.SignRequest(context.Background(), req, p.body, signer, opts); err != nil {
				return err
			}
			req.Header.Set(helpers.SignatureAgentHeader, member)
			return nil
		}
	}
	for form, signFn := range map[string]func(*http.Request) error{
		"well-known URL": sign(f.signer, `sig1="`+wellKnownAgent+`"`, "n0"),
		"bare origin":    sign(originFormSigner{f.signer}, `sig1="https://agent.example"`, "n1"),
	} {
		if resp := p.post(t, signFn); resp.status != http.StatusOK {
			t.Errorf("%s: status = %d, want 200", form, resp.status)
		}
	}
	calls := f.origin.verifiedCalls()
	if len(calls) != 2 {
		t.Fatalf("origin calls = %d, want 2", len(calls))
	}
	for i, vr := range calls {
		if vr.SignatureAgent != "https://agent.example" || vr.KeyDirectory != wellKnownAgent {
			t.Errorf("call %d verified (%q, %q), want (%q, %q)", i, vr.SignatureAgent, vr.KeyDirectory,
				"https://agent.example", wellKnownAgent)
		}
	}
}
