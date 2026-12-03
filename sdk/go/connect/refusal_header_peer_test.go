//go:build peernet

package connect_test

// The refusal header fields on the offer-derived leg and the delivery fetch, against a
// live peer on the peer network.

import (
	"context"
	"net/http"
	"testing"

	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/peernet"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// refusalEdge is refusalAnswer served as a peer, for the delivery leg: that leg dials
// https only, through the SSRF guard, so its edge is a peer on the peer network.
func refusalEdge(t *testing.T, status int, contentType, body string, lines ...fieldLine) *peernet.Peer {
	t.Helper()
	return peernet.Answering(t, refusalHandler(status, contentType, body, lines...).ServeHTTP)
}

// TestPeerTheOfferDerivedLegCarriesARefusalsHeaderFields covers the leg a usage report
// takes: an Exchange the offer named, resolved from its own manifest, over the
// guarded transport.
func TestPeerTheOfferDerivedLegCarriesARefusalsHeaderFields(t *testing.T) {
	peer, _ := manifestPeer(t,
		refusalHandler(http.StatusUnauthorized, "application/json", unauthenticatedEnvelope, acceptSignatureLine))
	wantSignatureAsked(t, reportUsageAt(context.Background(), t, peer, peer.Host))
}

// TestPeerTheDeliveryFetchCarriesTheEdgesRefusalFields covers the content leg: a refused
// proof is answered with the Accept-Signature that asks for the right one, a 403
// carries the discovery headers helpers.ParseDiscoveryHint reads, and a redirect
// carries nothing.
func TestPeerTheDeliveryFetchCarriesTheEdgesRefusalFields(t *testing.T) {
	sig := newSigningFixture(t)
	fetch := func(t *testing.T, edge *peernet.Peer) *foraconnect.CallError {
		t.Helper()
		_, err := fetchClient(edge, sig).Fetch(context.Background(), edge.URL+"/doc?agent_id=tp")
		return callErrorFrom(t, err)
	}

	t.Run("a refused proof is asked for again", func(t *testing.T) {
		edge := refusalEdge(t, http.StatusUnauthorized, "application/json",
			`{"error":"unauthorized","reason":"pop_sig_invalid"}`,
			fieldLine{helpers.AcceptSignatureHeader, helpers.PoPAcceptSignature})
		cerr := fetch(t, edge)
		if cerr.Status != http.StatusUnauthorized {
			t.Errorf("Status = %d, want 401", cerr.Status)
		}
		if got := fieldValue(cerr.Header, helpers.AcceptSignatureHeader); got != helpers.PoPAcceptSignature {
			t.Errorf("Accept-Signature = %q, want %q", got, helpers.PoPAcceptSignature)
		}
		assertFieldsNotRendered(t, cerr)
	})

	t.Run("a 403 names where the terms are", func(t *testing.T) {
		const rules, exchange = "https://publisher.test/.well-known/fora.json", vectorio.ExchangeHost
		edge := refusalEdge(t, http.StatusForbidden, "application/json", `{"error":"forbidden"}`,
			fieldLine{helpers.ContentRulesHeader, rules}, fieldLine{helpers.ExchangeHeader, exchange})
		cerr := fetch(t, edge)
		hint := helpers.ParseDiscoveryHint(cerr.Status, cerr.Header)
		if hint.ContentRulesState != helpers.HintValid || hint.ContentRules != rules {
			t.Errorf("content rules = %q (%v), want %q valid", hint.ContentRules, hint.ContentRulesState, rules)
		}
		if hint.ExchangeState != helpers.HintValid || hint.Exchange != exchange {
			t.Errorf("exchange = %q (%v), want %q valid", hint.Exchange, hint.ExchangeState, exchange)
		}
	})

	t.Run("a redirect carries nothing", func(t *testing.T) {
		edge := refusalEdge(t, http.StatusFound, "text/plain", "",
			fieldLine{"Location", "https://elsewhere.test/doc?token=" + headerProbe},
			fieldLine{"X-Fora-Probe", headerProbe})
		cerr := fetch(t, edge)
		if cerr.Header != nil {
			t.Errorf("Header = %v, want nil", cerr.Header)
		}
	})
}
