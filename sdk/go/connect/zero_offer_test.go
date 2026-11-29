package connect_test

// The zero core.VerifiedOffer, driven into each purchase verb through an SDK-built
// client over real HTTP to the SDK's own server faces. Go lets any caller write the
// zero value, so the compile guard cannot refuse it; each verb refuses it locally,
// naming the missing offer, and nothing reaches the server.

import (
	"context"
	"errors"
	"strings"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
)

func TestPurchaseVerbsRefuseTheZeroVerifiedOffer(t *testing.T) {
	sig := newSigningFixture(t)
	exchange := &recordingExecute{}
	exchangeURL := serveExchange(t, sig, exchange).URL
	broker := &relayBroker{answer: &forav1.BrokerTransactionResponse{}}
	brokerURL := serveBroker(t, sig, broker).URL
	client := foraconnect.NewClient(exchangeURL, foraconnect.WithSigner(sig.signer),
		foraconnect.WithSignatureAgent(agentDirectory), foraconnect.WithRequester(testRequester()))
	good := signedOfferAt(t, "offer-a", "exchange-a.test", "USD")
	var zero core.VerifiedOffer
	ctx := context.Background()

	verbs := map[string]struct {
		call   func() error
		reason string
	}{
		"Execute": {func() error {
			_, err := client.Execute(ctx, zero)
			return err
		}, "item 0 carries no offer"},
		"ExecuteBatch": {func() error {
			_, err := client.ExecuteBatch(ctx, []core.VerifiedOffer{good, zero})
			return err
		}, "item 1 carries no offer"},
		"BrokerClient.Execute": {func() error {
			_, err := brokerClient(brokerURL, sig).Execute(ctx, []core.VerifiedOffer{good, zero})
			return err
		}, "item 1 carries no offer"},
	}
	for name, verb := range verbs {
		t.Run(name, func(t *testing.T) {
			err := verb.call()
			var cerr *foraconnect.CallError
			if !errors.As(err, &cerr) || cerr.Kind != foraconnect.CallMalformed {
				t.Fatalf("error = %v, want a CallError of kind %v", err, foraconnect.CallMalformed)
			}
			if !strings.Contains(err.Error(), verb.reason) {
				t.Errorf("error = %v, want the reason %q", err, verb.reason)
			}
		})
	}
	if exchange.req != nil {
		t.Error("the Exchange was contacted; the refusal must be local")
	}
	if n := broker.hits.Load(); n != 0 {
		t.Errorf("the Broker was contacted %d time(s); the refusal must be local", n)
	}
}
