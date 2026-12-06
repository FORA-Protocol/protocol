package connect_test

// Purchase-refusal golden-vector emitter: the refusals of a purchase's inputs by the
// three purchase verbs, Client.Execute, Client.ExecuteBatch and BrokerClient.Execute.
//
// A purchase is refused before anything is sent when the client's configuration or
// the offers it is handed cannot make a purchase. Each row is one such input, driven
// through the real Go client against the SDK's own server faces; the row records the
// reason token the refusal carries, the failure class, and the item it names. The
// Python and TypeScript clients replay every row through their own public verbs and
// must refuse it with the same token, so a refusal the oracle adds or renames fails the
// ports until they follow. Which check runs first is not part of the contract, so a row
// has one fault: an input with several may be refused for any of them, and the SDKs may
// differ there. The one row with two,
// purchase-refusal#broker_execute_signature_agent_host_not_bare, pins a dependency, and
// its comment says which and why. A refusal whose token only the Go client gives is not
// a row: an https origin followed by another path is signature_agent_not_key_directory
// in Go, whose reader takes Web Bot Auth -01 key directory URLs, and
// signature_agent_not_origin in the ports, whose readers do not yet;
// broker_execute_test.go covers the Go side.
//
// The Python client keeps the Signature-Agent on its signer, so it configures none for a
// row without a signer; such a row's one fault is the missing signer in all three.
//
// The offers carry placeholder signatures: no purchase verb verifies an offer, which
// is the Verifier's job, and every row is refused before anything is signed. An item
// recorded as null is a VerifiedOffer that carries no offer: in Go the zero value
// core.VerifiedOffer{}, in the ports the escape a VerifiedOffer with no offer comes
// from.
//
// It only compares; a mismatch leaves a .got file beside the corpus (vectorio.Check). TEST
// INFRASTRUCTURE.

import (
	"context"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// TestGeneratePurchaseRefusalVectors emits the purchase-refusal corpus.
func TestGeneratePurchaseRefusalVectors(t *testing.T) {
	doc := map[string]any{
		"note": "Local refusals of the purchase verbs' own checks whose token the three SDKs " +
			"share, one fault per row except for a dependency the emitter names, captured from " +
			"the real Go client: nothing is sent, and the refusal carries the row's token. " +
			"A null item is a VerifiedOffer that carries no offer. Offer signatures are " +
			"placeholders: no purchase verb verifies an offer, and every row is refused " +
			"before anything is signed.",
		"vectors": buildPurchaseRefusalVectors(t),
	}
	vectorio.Require(t, purchaseRefusalVectorsPath, doc)
}

func purchaseRefusalCases() []purchaseRefusalCase {
	agent := &purchaseRequester{ID: harness.AgentRequesterID, Domain: harness.AgentHost}
	unnamed := &purchaseRequester{Domain: harness.AgentHost}
	noDomain := &purchaseRequester{ID: harness.AgentRequesterID}
	elsewhere := &purchaseRequester{ID: harness.AgentRequesterID, Domain: "someone-else.test"}
	offerA := &purchaseOffer{OfferID: "offer-a", Exchange: "exchange-a.test", Signature: "sig-offer-a"}
	offerA2 := &purchaseOffer{OfferID: "offer-a2", Exchange: "exchange-a.test", Signature: "sig-offer-a2"}
	offerB := &purchaseOffer{OfferID: "offer-b", Exchange: "exchange-b.test", Signature: "sig-offer-b"}
	unsigned := &purchaseOffer{OfferID: "offer-unsigned", Exchange: "exchange-a.test"}
	unaddressed := &purchaseOffer{OfferID: "offer-unaddressed", Signature: "sig-offer-unaddressed"}
	one := []*purchaseOffer{offerA}
	ok := func(name, verb string, offers []*purchaseOffer) purchaseRefusalCase {
		return purchaseRefusalCase{name, verb, agent, true, harness.AgentDirectory, offers}
	}
	return []purchaseRefusalCase{
		// One fault each, except the row that pins a dependency.
		{"execute_no_signer", "execute", agent, false, "", one},
		{"execute_no_requester", "execute", nil, true, harness.AgentDirectory, one},
		{"execute_requester_no_id", "execute", unnamed, true, harness.AgentDirectory, one},
		{"execute_requester_no_domain", "execute", noDomain, true, harness.AgentDirectory, one},
		ok("execute_zero_offer", "execute", []*purchaseOffer{nil}),
		ok("execute_unsigned_offer", "execute", []*purchaseOffer{unsigned}),
		ok("execute_batch_no_offers", "execute_batch", []*purchaseOffer{}),
		ok("execute_batch_zero_offer_between", "execute_batch", []*purchaseOffer{offerA, nil, offerA2}),
		ok("execute_batch_two_exchanges", "execute_batch", []*purchaseOffer{offerA, offerB}),
		ok("execute_batch_unsigned_offer", "execute_batch", []*purchaseOffer{offerA, unsigned}),
		{"broker_execute_no_signer", "broker_execute", agent, false, harness.AgentDirectory, one},
		{"broker_execute_no_requester", "broker_execute", nil, true, harness.AgentDirectory, one},
		{"broker_execute_requester_no_id", "broker_execute", unnamed, true, harness.AgentDirectory, one},
		{"broker_execute_no_signature_agent", "broker_execute", agent, true, "", one},
		{"broker_execute_signature_agent_no_host", "broker_execute", agent, true, "https://", one},
		// Two faults, pinning a dependency: requester.domain is not this host either, but
		// it is compared with the Signature-Agent's host only once that host is a bare
		// domain, so the host is refused whatever requester.domain says.
		{"broker_execute_signature_agent_host_not_bare", "broker_execute", agent, true, "https://agent_x.test", one},
		{"broker_execute_signature_agent_not_https", "broker_execute", agent, true, "http://agent.test", one},
		{"broker_execute_requester_not_signer", "broker_execute", elsewhere, true, harness.AgentDirectory, one},
		ok("broker_execute_no_offers", "broker_execute", []*purchaseOffer{}),
		ok("broker_execute_zero_offer_between", "broker_execute", []*purchaseOffer{offerA, nil, offerB}),
		ok("broker_execute_offer_names_no_exchange", "broker_execute", []*purchaseOffer{offerA, unaddressed}),
		ok("broker_execute_unsigned_offer", "broker_execute", []*purchaseOffer{offerA, unsigned}),
	}
}

func buildPurchaseRefusalVectors(t *testing.T) []purchaseRefusalVector {
	t.Helper()
	sig := newSigningFixture(t)
	exchange := &recordingExecute{}
	exchangeURL := serveExchange(t, sig, exchange).URL
	broker := &relayBroker{answer: &forav1.BrokerTransactionResponse{}}
	brokerURL := serveBroker(t, sig, broker).URL

	cases := purchaseRefusalCases()
	vectors := make([]purchaseRefusalVector, 0, len(cases))
	for _, c := range cases {
		opts := purchaseClientOptions(sig, c)
		offers := purchaseVerifiedOffers(c.offers)
		var err error
		switch c.verb {
		case "execute":
			_, err = foraconnect.NewClient(exchangeURL, opts...).Execute(context.Background(), offers[0])
		case "execute_batch":
			_, err = foraconnect.NewClient(exchangeURL, opts...).ExecuteBatch(context.Background(), offers)
		case "broker_execute":
			_, err = foraconnect.NewBrokerClient(brokerURL, opts...).Execute(context.Background(), offers)
		default:
			t.Fatalf("%s: unknown verb %q", c.name, c.verb)
		}
		if exchange.req != nil || broker.hits.Load() != 0 {
			t.Fatalf("%s: a server was contacted; every purchase refusal must be local", c.name)
		}
		vectors = append(vectors, purchaseRefusalOf(t, c, err))
	}
	return vectors
}
