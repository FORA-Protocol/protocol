//go:build peernet

package connect_test

// The refusal header fields on the offer-derived leg and the delivery fetch, against a
// live peer on the peer network.

import (
	"context"
	"net/http"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// TestPeerTheOfferDerivedLegCarriesARefusalsHeaderFields covers the leg a usage report
// takes: an Exchange the offer named, resolved from its own manifest, over the
// guarded transport.
func TestPeerTheOfferDerivedLegCarriesARefusalsHeaderFields(t *testing.T) {
	peer, _ := manifestPeer(t, refusal{
		status: http.StatusUnauthorized, contentType: "application/json",
		body: unauthenticatedEnvelope, lines: []fieldLine{acceptSignatureLine},
	}.answer())
	wantSignatureAsked(t, reportUsageAt(context.Background(), t, peer, peer.Host))
}

// TestPeerTheDeliveryFetchCarriesTheEdgesRefusalFields covers the content leg: a refused
// proof is answered with the Accept-Signature that asks for the right one, a 403
// carries the discovery headers helpers.ParseDiscoveryHint reads, and a redirect
// carries nothing.
func TestPeerTheDeliveryFetchCarriesTheEdgesRefusalFields(t *testing.T) {
	sig := newSigningFixture(t)

	t.Run("a refused proof is asked for again", func(t *testing.T) {
		cerr := refusal{
			status: http.StatusUnauthorized, contentType: "application/json",
			body:  `{"error":"unauthorized","reason":"pop_sig_invalid"}`,
			lines: []fieldLine{{helpers.AcceptSignatureHeader, helpers.PoPAcceptSignature}},
		}.fetch(t, sig)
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
		cerr := refusal{
			status: http.StatusForbidden, contentType: "application/json", body: `{"error":"forbidden"}`,
			lines: []fieldLine{{helpers.ContentRulesHeader, rules}, {helpers.ExchangeHeader, exchange}},
		}.fetch(t, sig)
		hint := helpers.ParseDiscoveryHint(cerr.Status, cerr.Header)
		if hint.ContentRulesState != helpers.HintValid || hint.ContentRules != rules {
			t.Errorf("content rules = %q (%v), want %q valid", hint.ContentRules, hint.ContentRulesState, rules)
		}
		if hint.ExchangeState != helpers.HintValid || hint.Exchange != exchange {
			t.Errorf("exchange = %q (%v), want %q valid", hint.Exchange, hint.ExchangeState, exchange)
		}
	})

	t.Run("a redirect carries nothing", func(t *testing.T) {
		cerr := refusal{
			status: http.StatusFound, contentType: "text/plain",
			lines: []fieldLine{
				{"Location", "https://elsewhere.test/doc?token=" + headerProbe},
				{"X-Fora-Probe", headerProbe},
			},
		}.fetch(t, sig)
		if cerr.Header != nil {
			t.Errorf("Header = %v, want nil", cerr.Header)
		}
	})
}
