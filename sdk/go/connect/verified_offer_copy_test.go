package connect_test

// A VerifiedOffer holds its own copy of the offer it was minted from. Neither the
// offer the caller passed to Verifier.Sort or RejectedOffer.Unsafe, nor the offer
// Offer() hands out, can change it afterwards, so Execute sends the offer exactly as
// it was verified.

import (
	"context"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
)

func TestVerifiedOffer_IsNotChangedThroughTheOffersItWasMintedFromOrHandsOut(t *testing.T) {
	sig := newSigningFixture(t)
	offers := newOfferFixture(t)
	origin := &recordingExecute{}
	client := foraconnect.NewClient(serveExchange(t, sig, origin).URL, foraconnect.WithSigner(sig.signer),
		foraconnect.WithSignatureAgent(agentDirectory), foraconnect.WithRequester(testRequester()))

	escaped := sampleOffer("offer-escaped")
	escaped.Signature = "sig-offer-escaped"
	minted := map[string]struct {
		verified core.VerifiedOffer
		source   *forav1.Offer
		wantID   string
	}{
		"Verifier.Sort": {verifyOne(t, offers), offers.good, offers.good.GetOfferId()},
		"RejectedOffer.Unsafe": {
			core.RejectedOffer{Offer: escaped}.Unsafe(), escaped, escaped.GetOfferId(),
		},
	}
	for name, m := range minted {
		t.Run(name, func(t *testing.T) {
			m.source.OfferId = "changed-at-the-source"
			m.verified.Offer().OfferId = "changed-through-Offer"
			if got := m.verified.Offer().GetOfferId(); got != m.wantID {
				t.Fatalf("Offer().OfferId = %q, want %q", got, m.wantID)
			}
			origin.req = nil
			if _, err := client.Execute(context.Background(), m.verified); err != nil {
				t.Fatalf("Execute: %v", err)
			}
			if got := origin.req.GetItems()[0].GetOffer().GetOfferId(); got != m.wantID {
				t.Errorf("the Exchange received offer %q, want %q", got, m.wantID)
			}
		})
	}
}
