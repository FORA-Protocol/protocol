package connect_test

// Purchase-refusal golden-vector emitter: every local refusal of the three purchase
// verbs, Client.Execute, Client.ExecuteBatch and BrokerClient.Execute.
//
// A purchase is refused before anything is sent when the client's configuration or
// the offers it is handed cannot make a purchase. Each row is one such input, driven
// through the real Go client against the SDK's own server faces; the row records the
// reason token the refusal carries, the failure class, and the item it names. A row
// with one fault pins a refusal's token. A row with two faults, one per adjacent pair
// of the checks buildTransaction runs, records the earlier check's token, so the rows
// together pin the order. The Python and TypeScript clients replay every row through
// their own public verbs and must refuse it with the same token, so a refusal the
// oracle adds, renames or reorders fails the ports until they follow.
//
// A row without a signer configures no Signature-Agent either: the Python client keeps
// the Signature-Agent on its signer, so that is the one input all three can state.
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
	"errors"
	"regexp"
	"strconv"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

const purchaseRefusalVectorsPath = "testdata/purchase-refusal-vectors.json"

// purchaseOffer is one item's offer: the fields the purchase verbs read.
type purchaseOffer struct {
	OfferID   string `json:"offer_id"`
	Exchange  string `json:"exchange"`
	Signature string `json:"signature"`
}

// purchaseRequester is the requester the client is configured with.
type purchaseRequester struct {
	ID     string `json:"id"`
	Domain string `json:"domain"`
}

// purchaseRefusalVector is one refused purchase.
type purchaseRefusalVector struct {
	Name string `json:"name"`
	// The verb: execute, execute_batch (Go's ExecuteBatch, the ports' execute with a
	// list) or broker_execute.
	Verb string `json:"verb"`
	// The configured requester; null when none is configured.
	Requester *purchaseRequester `json:"requester"`
	// Whether the client has a signer.
	Signer bool `json:"signer"`
	// The configured Signature-Agent origin, "" when none is configured.
	SignatureAgent string `json:"signature_agent"`
	// The items, in order; null is an item that carries no offer. execute takes
	// exactly one.
	Offers []*purchaseOffer `json:"offers"`
	// The failure class the refusal reports.
	Kind string `json:"kind"`
	// The index of the item the refusal names, null when it names none. The error
	// message says "item <n>".
	Item *int `json:"item"`
	// refused:<token>, the token the refusal carries.
	Outcome string `json:"outcome"`
}

// TestGeneratePurchaseRefusalVectors emits the purchase-refusal corpus.
func TestGeneratePurchaseRefusalVectors(t *testing.T) {
	doc := map[string]any{
		"note": "Every local refusal of the purchase verbs, one fault per row, captured from " +
			"the real Go client: nothing is sent, and the refusal carries the row's token. " +
			"A null item is a VerifiedOffer that carries no offer. Offer signatures are " +
			"placeholders: no purchase verb verifies an offer, and every row is refused " +
			"before anything is signed.",
		"vectors": buildPurchaseRefusalVectors(t),
	}
	vectorio.Require(t, purchaseRefusalVectorsPath, doc)
}

// purchaseRefusalCase is a row's input; the emitter fills in what the client did.
type purchaseRefusalCase struct {
	name, verb     string
	requester      *purchaseRequester
	signer         bool
	signatureAgent string
	offers         []*purchaseOffer
}

func purchaseRefusalCases() []purchaseRefusalCase {
	agent := &purchaseRequester{ID: "https://agent.test", Domain: "agent.test"}
	unnamed := &purchaseRequester{Domain: "agent.test"}
	noDomain := &purchaseRequester{ID: "https://agent.test"}
	elsewhere := &purchaseRequester{ID: "https://agent.test", Domain: "someone-else.test"}
	offerA := &purchaseOffer{OfferID: "offer-a", Exchange: "exchange-a.test", Signature: "sig-offer-a"}
	offerA2 := &purchaseOffer{OfferID: "offer-a2", Exchange: "exchange-a.test", Signature: "sig-offer-a2"}
	offerB := &purchaseOffer{OfferID: "offer-b", Exchange: "exchange-b.test", Signature: "sig-offer-b"}
	unsigned := &purchaseOffer{OfferID: "offer-unsigned", Exchange: "exchange-a.test"}
	unsignedB := &purchaseOffer{OfferID: "offer-unsigned-b", Exchange: "exchange-b.test"}
	unaddressed := &purchaseOffer{OfferID: "offer-unaddressed", Signature: "sig-offer-unaddressed"}
	unaddressedUnsigned := &purchaseOffer{OfferID: "offer-unaddressed-unsigned"}
	one := []*purchaseOffer{offerA}
	none := []*purchaseOffer{}
	ok := func(name, verb string, offers []*purchaseOffer) purchaseRefusalCase {
		return purchaseRefusalCase{name, verb, agent, true, agentDirectory, offers}
	}
	return []purchaseRefusalCase{
		// One fault each.
		{"execute_no_signer", "execute", agent, false, "", one},
		{"execute_no_requester", "execute", nil, true, agentDirectory, one},
		{"execute_requester_no_id", "execute", unnamed, true, agentDirectory, one},
		{"execute_requester_no_domain", "execute", noDomain, true, agentDirectory, one},
		ok("execute_zero_offer", "execute", []*purchaseOffer{nil}),
		ok("execute_unsigned_offer", "execute", []*purchaseOffer{unsigned}),
		ok("execute_batch_no_offers", "execute_batch", []*purchaseOffer{}),
		ok("execute_batch_zero_offer_between", "execute_batch", []*purchaseOffer{offerA, nil, offerA2}),
		ok("execute_batch_two_exchanges", "execute_batch", []*purchaseOffer{offerA, offerB}),
		ok("execute_batch_unsigned_offer", "execute_batch", []*purchaseOffer{offerA, unsigned}),
		{"broker_execute_no_signer", "broker_execute", agent, false, "", one},
		{"broker_execute_no_requester", "broker_execute", nil, true, agentDirectory, one},
		{"broker_execute_requester_no_id", "broker_execute", unnamed, true, agentDirectory, one},
		{"broker_execute_no_signature_agent", "broker_execute", agent, true, "", one},
		{"broker_execute_signature_agent_no_host", "broker_execute", agent, true, "https://", one},
		{"broker_execute_signature_agent_host_not_bare", "broker_execute", agent, true, "https://agent_x.test", one},
		{"broker_execute_requester_not_signer", "broker_execute", elsewhere, true, agentDirectory, one},
		ok("broker_execute_no_offers", "broker_execute", []*purchaseOffer{}),
		ok("broker_execute_zero_offer_between", "broker_execute", []*purchaseOffer{offerA, nil, offerB}),
		ok("broker_execute_offer_names_no_exchange", "broker_execute", []*purchaseOffer{offerA, unaddressed}),
		ok("broker_execute_unsigned_offer", "broker_execute", []*purchaseOffer{offerA, unsigned}),
		// Two faults each, one per adjacent pair of checks: the row's outcome is the
		// earlier check's, which pins the order buildTransaction runs them in.
		{"execute_no_signer_before_no_requester", "execute", nil, false, "", one},
		{"broker_execute_no_signer_before_no_signature_agent", "broker_execute", agent, false, "", one},
		{"execute_batch_no_requester_before_no_offers", "execute_batch", nil, true, agentDirectory, none},
		{"broker_execute_requester_no_domain_before_not_signer", "broker_execute", noDomain, true, agentDirectory, one},
		{"broker_execute_requester_not_signer_before_no_offers", "broker_execute", elsewhere, true, agentDirectory, none},
		ok("execute_batch_no_offers_before_offer_rule", "execute_batch", none),
		ok("execute_batch_zero_offer_before_two_exchanges", "execute_batch", []*purchaseOffer{nil, offerA}),
		ok("execute_batch_two_exchanges_before_unsigned", "execute_batch", []*purchaseOffer{offerA, unsignedB}),
		ok("broker_execute_unaddressed_before_unsigned", "broker_execute", []*purchaseOffer{offerA, unaddressedUnsigned}),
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

func purchaseClientOptions(sig signingFixture, c purchaseRefusalCase) []foraconnect.ClientOption {
	var opts []foraconnect.ClientOption
	if c.requester != nil {
		opts = append(opts, foraconnect.WithRequester(&forav1.Requester{
			Id: c.requester.ID, Domain: c.requester.Domain, Type: forav1.RequesterType_REQUESTER_TYPE_AGENT,
		}))
	}
	if c.signer {
		opts = append(opts, foraconnect.WithSigner(sig.signer))
	}
	if c.signatureAgent != "" {
		opts = append(opts, foraconnect.WithSignatureAgent(c.signatureAgent))
	}
	return opts
}

// purchaseVerifiedOffers mints each item through the public escape, the way an
// application holding an unverified offer would; a null item is the zero value.
func purchaseVerifiedOffers(items []*purchaseOffer) []core.VerifiedOffer {
	offers := make([]core.VerifiedOffer, 0, len(items))
	for _, item := range items {
		if item == nil {
			offers = append(offers, core.VerifiedOffer{})
			continue
		}
		offers = append(offers, core.RejectedOffer{Offer: &forav1.Offer{
			OfferId: item.OfferID, Exchange: item.Exchange, Signature: item.Signature,
		}}.Unsafe())
	}
	return offers
}

var itemNamed = regexp.MustCompile(`\bitem (\d+)\b`)

// purchaseRefusalSentinels binds the tokens whose refusal wraps a Go sentinel to
// that sentinel: a caller that matches it with errors.Is must still reach it
// through the helpers.RefusalError the refusal carries.
var purchaseRefusalSentinels = map[string]error{
	"unnamed_requester":          helpers.ErrAcceptanceRequesterEmpty,
	"signature_agent_required":   helpers.ErrSignatureAgentRequired,
	"signature_agent_not_origin": helpers.ErrSignatureAgentNotOrigin,
}

// purchaseRefusalOf records what the client did with c: the failure class, the
// reason token and the item its message names.
func purchaseRefusalOf(t *testing.T, c purchaseRefusalCase, err error) purchaseRefusalVector {
	t.Helper()
	var cerr *foraconnect.CallError
	var refusal *helpers.RefusalError
	if !errors.As(err, &cerr) || !errors.As(err, &refusal) {
		t.Fatalf("%s: error = %v, want a CallError carrying a helpers.RefusalError", c.name, err)
	}
	if sentinel, ok := purchaseRefusalSentinels[refusal.Reason]; ok && !errors.Is(err, sentinel) {
		t.Errorf("%s: error = %v, want it to match %v with errors.Is", c.name, err, sentinel)
	}
	v := purchaseRefusalVector{
		Name: c.name, Verb: c.verb, Requester: c.requester, Signer: c.signer,
		SignatureAgent: c.signatureAgent, Offers: c.offers,
		Kind: cerr.Kind.String(), Outcome: vectorio.Outcome(refusal.Reason),
	}
	if m := itemNamed.FindStringSubmatch(refusal.Error()); m != nil {
		n, _ := strconv.Atoi(m[1])
		v.Item = &n
	}
	return v
}
