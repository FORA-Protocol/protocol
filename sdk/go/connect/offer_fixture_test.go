package connect_test

// The offers the connect_test package's files share. They sit in a file that declares
// no test (ADR-003 rule 5).

import (
	"crypto/ed25519"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// offerFixture is a discovery-scenario worth of offers: an offer signed by the
// exchange's genuine offer-signing key (good) and one signed by a foreign key
// (doctored). The server returns both; the SDK Verifier must sort them.
type offerFixture struct {
	exchangeKey ed25519.PrivateKey
	exchangePub ed25519.PublicKey
	good        *forav1.Offer
	doctored    *forav1.Offer
}

// newOfferFixture mints two offers, signs the first with the exchange key and the
// second with an attacker key, and returns the exchange public key the client's
// KeyResolver will resolve for offer verification.
func newOfferFixture(t *testing.T) offerFixture {
	t.Helper()
	exPriv, exPub := harness.Key(t, "exchange-offer-key").Pair()
	attackerPriv := harness.Key(t, "attacker-offer-key").Private
	good := signOffer(t, exPriv, sampleOffer("offer-good"))
	doctored := signOffer(t, attackerPriv, sampleOffer("offer-doctored")) // wrong key
	return offerFixture{exchangeKey: exPriv, exchangePub: exPub, good: good, doctored: doctored}
}

// signOffer signs o with priv, sets its signature and the algorithm, and returns
// it; it fails the test when the SDK refuses to sign o.
func signOffer(t *testing.T, priv ed25519.PrivateKey, o *forav1.Offer) *forav1.Offer {
	t.Helper()
	sig, err := helpers.SignOffer(priv, o)
	if err != nil {
		t.Fatalf("sign offer %s: %v", o.GetOfferId(), err)
	}
	o.Signature, o.SignatureAlgorithm = sig, helpers.OfferSignatureAlgorithm
	return o
}

// modelessOffer is sampleOffer's offer with the pricing model left unset, which the
// proto rules refuse (Pricing.model is not_in [0]).
func modelessOffer() *forav1.Offer {
	o := sampleOffer("offer-modeless")
	o.Pricing.Model = forav1.PricingModel_PRICING_MODEL_UNSPECIFIED
	return o
}

// sampleOffer builds a minimal Offer that passes the proto rules, carrying a future
// expiry so it is not rejected on freshness grounds.
func sampleOffer(id string) *forav1.Offer {
	return &forav1.Offer{
		OfferId: id,
		// A wire-valid offer always names its exchange, and the execute path
		// signs a request acceptance only for offers that do — leaving this
		// empty would route every test around the production branch.
		Exchange:  vectorio.ExchangeHost,
		ExpiresAt: timestampProto(harness.Wall().Add(1 * time.Hour)),
		Pricing:   &forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_FLAT, Rate: "0.05", Currency: "USD"},
		Terms:     []*forav1.LicenseTerm{{Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED}},
	}
}
