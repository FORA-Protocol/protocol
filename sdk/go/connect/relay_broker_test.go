package connect_test

// The Broker that records what it relays and answers as a test says, and the signed
// offers that name it.

import (
	"context"
	"crypto/ed25519"
	"sync"
	"sync/atomic"
	"testing"

	connectrpc "connectrpc.com/connect"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

// relayBroker records the purchase it received and answers with a canned
// combined response, or with a refusal of its own.
type relayBroker struct {
	forav1connect.UnimplementedBrokerServiceHandler
	answer  *forav1.BrokerTransactionResponse
	refusal error

	mu   sync.Mutex
	got  *forav1.TransactionRequest
	hits atomic.Int64
}

func (b *relayBroker) ExecuteTransaction(
	ctx context.Context, req *connectrpc.Request[forav1.TransactionRequest],
) (*connectrpc.Response[forav1.BrokerTransactionResponse], error) {
	b.hits.Add(1)
	if _, err := stack.RequireVerified(ctx); err != nil {
		return nil, err
	}
	b.mu.Lock()
	b.got = req.Msg
	b.mu.Unlock()
	if b.refusal != nil {
		return nil, b.refusal
	}
	return connectrpc.NewResponse(b.answer), nil
}

func (b *relayBroker) received() *forav1.TransactionRequest {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.got
}

// signedOfferAt mints an offer issued by exchange, priced in currency, signed by
// that Exchange's key, and verifies it as a Verifier that resolved that key would.
func signedOfferAt(t *testing.T, id, exchange, currency string) core.VerifiedOffer {
	t.Helper()
	priv := harness.Key(t, "exchange-key-"+exchange).Private
	offer := sampleOffer(id)
	offer.Exchange = exchange
	offer.Pricing = &forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_FLAT, Rate: "1.25", Currency: currency}
	sigHex, err := helpers.SignOffer(priv, offer)
	if err != nil {
		t.Fatal(err)
	}
	offer.Signature = sigHex
	offer.SignatureAlgorithm = helpers.OfferSignatureAlgorithm
	keys := helpers.NewStaticKeyResolver(
		map[string]ed25519.PublicKey{exchange: harness.Key(t, "exchange-key-"+exchange).Public},
	)
	return sortOne(t, keys, offer)
}
