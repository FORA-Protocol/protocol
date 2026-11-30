package core_test

// The SigningTransport's Signature-Agent option where a corpus row cannot express the
// case: a second signer's member beside the first, and no option at all. Every
// configured value is a signer row of wba-signature-agent-vectors.json, replayed in
// wba_signature_agent_corpus_test.go.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/wbadir"
)

// wellKnown is the key directory URL served from origin, the value a Web Bot Auth
// -01 signer sends as its Signature-Agent member.
func wellKnown(origin string) string {
	return origin + wbadir.Path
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
	if cap.req == nil {
		t.Fatal("the agent's request did not reach the base transport")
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

// TestSigningTransport_RefusesWithoutADirectory pins that a transport built with no
// Signature-Agent option sends nothing: it returns ErrSignatureAgentRequired and the
// base transport is not reached. That is the one case no corpus row can express;
// every configured value is a signer row of wba-signature-agent-vectors.json, which
// TestSigningTransport_ReplaysTheWBASignerCorpus drives through this transport.
func TestSigningTransport_RefusesWithoutADirectory(t *testing.T) {
	t.Parallel()
	cap := &captureTransport{}
	err := roundTrip(core.NewSigningTransport(testSigner(t), cap),
		bodiedRequest(t, "/fora.exchange.v1.ExchangeService/DiscoverResources"))
	if !errors.Is(err, helpers.ErrSignatureAgentRequired) {
		t.Errorf("RoundTrip error = %v; want %v", err, helpers.ErrSignatureAgentRequired)
	}
	if cap.req != nil {
		t.Error("a refused request reached the base transport")
	}
}
