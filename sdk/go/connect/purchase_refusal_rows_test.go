package connect_test

// The purchase-refusal corpus: its path, its rows, and how a row's purchase runs and
// which refusal it reports.

import (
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

// purchaseRefusalCase is a row's input; the emitter fills in what the client did.
type purchaseRefusalCase struct {
	name, verb     string
	requester      *purchaseRequester
	signer         bool
	signatureAgent string
	offers         []*purchaseOffer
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
	"unnamed_requester":                 helpers.ErrAcceptanceRequesterEmpty,
	"signature_agent_required":          helpers.ErrSignatureAgentRequired,
	"signature_agent_not_origin":        helpers.ErrSignatureAgentNotOrigin,
	"signature_agent_not_key_directory": helpers.ErrSignatureAgentNotKeyDirectory,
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
