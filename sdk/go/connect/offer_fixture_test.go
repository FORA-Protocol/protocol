package connect_test

// The offers the connect_test package's files share. They sit in a file that declares
// no test (ADR-003 rule 5).

import (
	"crypto/ed25519"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// offerFixture is a discovery-scenario worth of offers: an offer signed by the
// exchange's genuine offer-signing key (good) and one signed by a foreign key
// (doctored). The server returns both; the SDK Verifier must sort them.
type offerFixture struct {
	exchangePub ed25519.PublicKey
	good        *forav1.Offer
	doctored    *forav1.Offer
}

// newOfferFixture mints two offers, signs the first with the exchange key and the
// second with an attacker key, and returns the exchange public key the client's
// KeyResolver will resolve for offer verification.
func newOfferFixture(t *testing.T) offerFixture {
	t.Helper()
	exPub, exPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate exchange offer key: %v", err)
	}
	_, attackerPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate attacker key: %v", err)
	}
	good := sampleOffer("offer-good")
	goodSig, err := helpers.SignOffer(exPriv, good)
	if err != nil {
		t.Fatalf("sign good offer: %v", err)
	}
	good.Signature = goodSig
	good.SignatureAlgorithm = helpers.OfferSignatureAlgorithm

	doctored := sampleOffer("offer-doctored")
	badSig, err := helpers.SignOffer(attackerPriv, doctored) // wrong key
	if err != nil {
		t.Fatalf("sign doctored offer: %v", err)
	}
	doctored.Signature = badSig
	doctored.SignatureAlgorithm = helpers.OfferSignatureAlgorithm

	return offerFixture{exchangePub: exPub, good: good, doctored: doctored}
}

// sampleOffer builds a minimal, valid Offer carrying a future expiry so it is not
// rejected on freshness grounds.
func sampleOffer(id string) *forav1.Offer {
	return &forav1.Offer{
		OfferId: id,
		// A wire-valid offer always names its exchange, and the execute path
		// signs a request acceptance only for offers that do — leaving this
		// empty would route every test around the production branch.
		Exchange:  vectorio.ExchangeHost,
		ExpiresAt: timestampProto(time.Now().Add(1 * time.Hour)),
		Pricing:   &forav1.Pricing{Rate: "0.05", Currency: "USD"},
	}
}
