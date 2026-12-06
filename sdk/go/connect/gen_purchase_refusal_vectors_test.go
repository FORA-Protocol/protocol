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
// A VerifiedOffer comes only from a Verifier, so each offer is signed by a fixed key of
// its exchange and verified, and the row records the signature that resulted. Every row
// is refused before anything is signed or sent. An item recorded as null is a
// VerifiedOffer that carries no offer: in Go the zero value core.VerifiedOffer{}, in the
// ports the escape a VerifiedOffer with no offer comes from.
//
// It only compares; a mismatch leaves a .got file beside the corpus (vectorio.Check). TEST
// INFRASTRUCTURE.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"regexp"
	"strconv"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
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
		"note": "Local refusals of the purchase verbs' own checks whose token the three SDKs " +
			"share, one fault per row except for a dependency the emitter names, captured from " +
			"the real Go client: nothing is sent, and the refusal carries the row's token. " +
			"A null item is a VerifiedOffer that carries no offer. Every other item is an " +
			"offer its exchange's fixed key signed, which a Verifier verified, and the row " +
			"records the signature; every row is refused before anything is signed.",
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
	agent := &purchaseRequester{ID: harness.AgentRequesterID, Domain: harness.AgentHost}
	unnamed := &purchaseRequester{Domain: harness.AgentHost}
	noDomain := &purchaseRequester{ID: harness.AgentRequesterID}
	elsewhere := &purchaseRequester{ID: harness.AgentRequesterID, Domain: "someone-else.test"}
	offerA := &purchaseOffer{OfferID: "offer-a", Exchange: "exchange-a.test"}
	offerA2 := &purchaseOffer{OfferID: "offer-a2", Exchange: "exchange-a.test"}
	offerB := &purchaseOffer{OfferID: "offer-b", Exchange: "exchange-b.test"}
	unaddressed := &purchaseOffer{OfferID: "offer-unaddressed"}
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
		ok("execute_batch_no_offers", "execute_batch", []*purchaseOffer{}),
		ok("execute_batch_zero_offer_between", "execute_batch", []*purchaseOffer{offerA, nil, offerA2}),
		ok("execute_batch_two_exchanges", "execute_batch", []*purchaseOffer{offerA, offerB}),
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
		offers := purchaseVerifiedOffers(t, c.offers)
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
		requester := harness.Requester()
		requester.Id, requester.Domain = c.requester.ID, c.requester.Domain
		opts = append(opts, foraconnect.WithRequester(requester))
	}
	if c.signer {
		opts = append(opts, foraconnect.WithSigner(sig.signer))
	}
	if c.signatureAgent != "" {
		opts = append(opts, foraconnect.WithSignatureAgent(c.signatureAgent))
	}
	return opts
}

// purchaseOfferExpiry is when the offers of a row expire: far enough ahead that no run
// finds one stale, and fixed so the signature the row records never changes.
var purchaseOfferExpiry = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)

// purchaseVerifiedOffers signs each item with the fixed key of its exchange, verifies it
// as a Verifier does, records the signature on the item, and returns what the verifier
// accepted; a null item is the zero value.
func purchaseVerifiedOffers(t *testing.T, items []*purchaseOffer) []core.VerifiedOffer {
	t.Helper()
	offers := make([]core.VerifiedOffer, 0, len(items))
	for _, item := range items {
		if item == nil {
			offers = append(offers, core.VerifiedOffer{})
			continue
		}
		key := harness.Key(t, "purchase-refusal-"+item.Exchange)
		offer := signOffer(t, key.Private, &forav1.Offer{
			OfferId: item.OfferID, Exchange: item.Exchange,
			ExpiresAt: timestamppb.New(purchaseOfferExpiry),
			Pricing:   &forav1.Pricing{Rate: "0.05", Currency: "USD"},
		})
		item.Signature = offer.GetSignature()
		keys := helpers.NewStaticKeyResolver(map[string]ed25519.PublicKey{item.Exchange: key.Public})
		offers = append(offers, sortOne(t, keys, offer))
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
	cerr := callErrorFrom(t, err)
	var refusal *helpers.RefusalError
	if !errors.As(err, &refusal) {
		t.Fatalf("%s: error = %v, want it to carry a helpers.RefusalError", c.name, err)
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
