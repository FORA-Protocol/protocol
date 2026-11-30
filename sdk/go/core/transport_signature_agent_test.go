package core_test

// The SigningTransport's Signature-Agent option: the member every signature names,
// in the Web Bot Auth -01 form, and the refusals that send nothing.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// ---------------------------------------------------------------------------
// (c) WithSignatureAgent — every signature's own Signature-Agent member.
// ---------------------------------------------------------------------------

// wellKnown is the key directory URL served from origin, the value a Web Bot Auth
// -01 signer sends as its Signature-Agent member.
func wellKnown(origin string) string {
	return origin + "/.well-known/http-message-signatures-directory"
}

// TestWithSignatureAgent_StampsTheSignersMember pins that the directory becomes
// the signature's own dictionary member, covered by it, in the -01 form: a
// configured origin is completed to its well-known URL, and a configured URL is
// sent as it is.
func TestWithSignatureAgent_StampsTheSignersMember(t *testing.T) {
	t.Parallel()
	const origin = "https://broker.example.com"
	for _, dir := range []string{origin, wellKnown(origin)} {
		cap := &captureTransport{}
		tr := core.NewSigningTransport(testSigner(t), cap, core.WithSignatureAgent(dir))

		req := bodiedRequest(t, "/fora.exchange.v1.ExchangeService/DiscoverResources")
		if _, err := tr.RoundTrip(req); err != nil {
			t.Fatalf("%s: RoundTrip: %v", dir, err)
		}
		if got := cap.req.Header.Get("Signature-Agent"); got != `sig1="`+wellKnown(origin)+`"` {
			t.Errorf("%s: Signature-Agent = %q; want the one-member dictionary naming the well-known URL", dir, got)
		}
		if got := cap.req.Header.Get("Signature-Input"); !strings.Contains(got, `"signature-agent";key="sig1"`) ||
			!strings.Contains(got, `tag="web-bot-auth"`) {
			t.Errorf("%s: Signature-Input = %q; want the member covered and the Web Bot Auth tag", dir, got)
		}
	}
}

// TestWithSignatureAgent_AppendsBesideTheEarlierMember pins that a second signer
// adds its own member beside the agent's, which stays byte-for-byte untouched so
// the agent's signature still verifies.
func TestWithSignatureAgent_AppendsBesideTheEarlierMember(t *testing.T) {
	t.Parallel()
	cap := &captureTransport{}
	agent := core.NewSigningTransport(testSigner(t), cap, core.WithSignatureAgent("https://agent.example.com"))
	req := bodiedRequest(t, "/fora.exchange.v1.ExchangeService/DiscoverResources")
	if _, err := agent.RoundTrip(req); err != nil {
		t.Fatalf("agent RoundTrip: %v", err)
	}
	signed := cap.req.Clone(context.Background())
	signed.Body = io.NopCloser(bytes.NewReader([]byte(`{"test":true}`)))
	relay := core.NewSigningTransport(testSigner(t), cap, core.WithSignatureAgent("https://broker.example.com"))
	if _, err := relay.RoundTrip(signed); err != nil {
		t.Fatalf("relay RoundTrip: %v", err)
	}
	want := `sig1="` + wellKnown(
		"https://agent.example.com",
	) + `", sig2="` + wellKnown(
		"https://broker.example.com",
	) + `"`
	if got := cap.req.Header.Get("Signature-Agent"); got != want {
		t.Errorf("Signature-Agent = %q; want %q", got, want)
	}
}

// TestSigningTransport_RefusesWithoutADirectory pins that a request is never
// sent with a signature naming no directory: the transport returns the error and
// the base transport is not reached.
func TestSigningTransport_RefusesWithoutADirectory(t *testing.T) {
	t.Parallel()
	cap := &captureTransport{}
	for name, tc := range map[string]struct {
		tr   http.RoundTripper
		want error
	}{
		"no directory": {core.NewSigningTransport(testSigner(t), cap), helpers.ErrSignatureAgentRequired},
		"not an https origin": {core.NewSigningTransport(testSigner(t), cap,
			core.WithSignatureAgent("http://agent.example.com")), helpers.ErrSignatureAgentNotOrigin},
		"another path": {core.NewSigningTransport(testSigner(t), cap,
			core.WithSignatureAgent("https://agent.example.com/jwks.json")), helpers.ErrSignatureAgentNotKeyDirectory},
		"a query": {core.NewSigningTransport(testSigner(t), cap,
			core.WithSignatureAgent(wellKnown("https://agent.example.com")+"?v=1")), helpers.ErrSignatureAgentNotKeyDirectory},
	} {
		err := roundTrip(tc.tr, bodiedRequest(t, "/fora.exchange.v1.ExchangeService/DiscoverResources"))
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: RoundTrip error = %v; want %v", name, err, tc.want)
		}
	}
	if cap.req != nil {
		t.Error("a refused request reached the base transport")
	}
}
