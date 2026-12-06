package helpers_test

// The offer the offer tests start from, and the check that its signature verifies.

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func sampleOffer() *forav1.Offer {
	return &forav1.Offer{
		OfferId: "of_1",
		Pricing: &forav1.Pricing{
			Model:    forav1.PricingModel_PRICING_MODEL_PER_UNIT,
			Rate:     "0.05",
			Currency: "USD",
		},
		ExpiresAt: timestamppb.New(time.Unix(1700000300, 0)),
	}
}

// verifiesOver reports whether the hex signature sign returns verifies under pub
// directly over the bytes canonical returns.
func verifiesOver(
	t *testing.T, pub ed25519.PublicKey, sign func() (string, error), canonical func() ([]byte, error),
) bool {
	t.Helper()
	sigHex, err := sign()
	if err != nil {
		t.Fatal(err)
	}
	canon, err := canonical()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.Verify(pub, canon, sig)
}
