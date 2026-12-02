package connect_test

// A VerifiedOffer holds its own copy of the offer it was minted from. Neither the
// offer the caller passed to Verifier.Sort or RejectedOffer.Unsafe, nor the offer
// Offer() hands out, can change it afterwards, nested fields included, and a change
// the caller makes while Sort checks the offer does not reach what was verified. So
// Execute sends the offer exactly as it was minted.

import (
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// changingResolver resolves the Exchange's key and, while it does, changes the offer
// the caller passed to Sort: the check runs between the copy and the mint.
type changingResolver struct {
	key    ed25519.PublicKey
	source *forav1.Offer
}

func (r changingResolver) Resolve(context.Context, string) (ed25519.PublicKey, error) {
	r.source.Pricing.Rate = "0.00"
	return r.key, nil
}

func TestVerifiedOffer_IsNotChangedThroughTheOffersItWasMintedFromOrHandsOut(t *testing.T) {
	sig := newSigningFixture(t)
	origin := &recordingExecute{}
	client := foraconnect.NewClient(serveExchange(t, sig, origin).URL, foraconnect.WithSigner(sig.signer),
		foraconnect.WithSignatureAgent(agentDirectory), foraconnect.WithRequester(testRequester()))

	mints := map[string]func(*forav1.Offer, ed25519.PublicKey) core.VerifiedOffer{
		"Verifier.Sort strict": func(o *forav1.Offer, key ed25519.PublicKey) core.VerifiedOffer {
			return sortOne(t, core.Strict, helpers.NewStaticKeyResolver(map[string]ed25519.PublicKey{"exchange.test": key}), o)
		},
		"Verifier.Sort off": func(o *forav1.Offer, _ ed25519.PublicKey) core.VerifiedOffer {
			return sortOne(t, core.Off, nil, o)
		},
		"RejectedOffer.Unsafe": func(o *forav1.Offer, _ ed25519.PublicKey) core.VerifiedOffer {
			return core.RejectedOffer{Offer: o}.Unsafe()
		},
		"Verifier.Sort strict, changed during the check": func(o *forav1.Offer, key ed25519.PublicKey) core.VerifiedOffer {
			return sortOne(t, core.Strict, changingResolver{key: key, source: o}, o)
		},
	}
	for name, mint := range mints {
		t.Run(name, func(t *testing.T) {
			offers := newOfferFixture(t)
			source := offers.good
			wantID, wantRate := source.GetOfferId(), source.GetPricing().GetRate()
			verified := mint(source, offers.exchangePub)

			source.OfferId, source.Pricing.Rate = "changed-at-the-source", "0.01"
			read := verified.Offer()
			read.OfferId, read.Pricing.Rate = "changed-through-Offer", "0.02"
			if got := verified.Offer(); got.GetOfferId() != wantID || got.GetPricing().GetRate() != wantRate {
				t.Fatalf("Offer() = %q at %q, want %q at %q",
					got.GetOfferId(), got.GetPricing().GetRate(), wantID, wantRate)
			}
			origin.req = nil
			if _, err := client.Execute(context.Background(), verified); err != nil {
				t.Fatalf("Execute: %v", err)
			}
			sent := origin.req.GetItems()[0].GetOffer()
			if sent.GetOfferId() != wantID || sent.GetPricing().GetRate() != wantRate {
				t.Errorf("the Exchange received %q at %q, want %q at %q",
					sent.GetOfferId(), sent.GetPricing().GetRate(), wantID, wantRate)
			}
		})
	}
}

// sortOne sorts one offer and requires it verified.
func sortOne(t *testing.T, mode core.Mode, keys helpers.KeyResolver, o *forav1.Offer) core.VerifiedOffer {
	t.Helper()
	sorted := core.NewVerifier(mode, keys, time.Now).Sort(context.Background(), []*forav1.Offer{o})
	if len(sorted.Verified) != 1 {
		t.Fatalf("the offer did not verify: %+v", sorted.Rejected)
	}
	return sorted.Verified[0]
}
