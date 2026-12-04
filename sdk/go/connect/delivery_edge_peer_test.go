//go:build peernet

package connect_test

// The delivery fetch against a live edge on the peer network.

import (
	"context"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/loopback"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/peernet"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/wbadir"
)

// Fetch dials whatever URL it is given, with the agent's proof of possession: the
// edge decides.
func TestPeerFetch_DialsTheURLAsGivenWithTheAgentProof(t *testing.T) {
	sig := newSigningFixture(t)
	edge := peernet.Replying(t, loopback.Answer{Body: "licensed bytes"})
	client := peerClient(edge, sig)
	target := edge.URL + "/content/asset-2?Expires=4102444800&Signature=c2lnbmF0dXJl&Key-Pair-Id=K2JCJMDEHXQW5F"

	content, err := client.Fetch(context.Background(), target)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if string(content.Body) != "licensed bytes" {
		t.Errorf("body = %q", content.Body)
	}
	seen := edge.Received(t)
	if seen.URL.RequestURI() != "/content/asset-2?Expires=4102444800&Signature=c2lnbmF0dXJl&Key-Pair-Id=K2JCJMDEHXQW5F" {
		t.Fatalf("the edge saw %v, want the URL as given", seen.URL)
	}
	if seen.Header.Get(helpers.AgentKeyHeader) == "" || seen.Header.Get("Signature") == "" {
		t.Error("the fetch carries no proof of possession")
	}
	// The proof names the agent's key directory in the WG-01 form: the
	// configured origin completed to its well-known URL.
	want := `sig1="` + wbadir.URL(vectorio.AgentDirectory) + `"`
	if got := seen.Header.Get(helpers.SignatureAgentHeader); got != want {
		t.Errorf("proof Signature-Agent = %q, want %q", got, want)
	}
}
