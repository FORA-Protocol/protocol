package helpers

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/clock"
)

// ErrOfferExpired signals that a presented offer is not usable on freshness
// grounds: its signed expires_at is in the past, or it carries no expires_at at
// all (see VerifyPresentedOffer's fail-closed policy). Distinct from
// ErrOfferSignatureInvalid — the signature checked out, the offer is just stale.
var ErrOfferExpired = errors.New("helpers: offer expired")

// VerifyPresentedOffer is the stateless {verified, rejected} primitive for a
// reflected Offer: the agent presents the WHOLE signed Offer and the
// verifier checks it against its own key over the exact presented bytes — no
// reconstruct-from-catalog. It returns nil only when BOTH hold, in this order:
//
//  1. offer.signature is a valid Ed25519 signature over the canonical Offer
//     (expires_at included) under exchangePub — else ErrOfferSignatureInvalid.
//  2. the signed expires_at is at or after now — else ErrOfferExpired.
//
// Signature is checked first so freshness never leaks for a tampered offer.
// Freshness uses the injected now, and a zero now is the wall clock; expires_at is
// inclusive, so now == expires_at is still valid. An offer with NO expires_at is
// rejected fail-closed: FORA offers are minted at discovery as now+TTL, so a
// missing expiry is a forever-token and unsafe to honor.
func VerifyPresentedOffer(offer *forav1.Offer, exchangePub ed25519.PublicKey, now time.Time) error {
	if offer == nil {
		return errors.New("helpers: offer is nil")
	}
	if err := VerifyOffer(offer, offer.GetSignature(), exchangePub); err != nil {
		return err
	}
	ts := offer.GetExpiresAt()
	if ts == nil {
		return &RefusalError{Reason: "offer_expired", Err: fmt.Errorf("%w: offer carries no expires_at", ErrOfferExpired)}
	}
	now = clock.At(now)
	if expiry := ts.AsTime(); expiry.Before(now) {
		return &RefusalError{Reason: "offer_expired", Err: fmt.Errorf("%w: expires_at %s is before now %s",
			ErrOfferExpired, expiry.Format(time.RFC3339), now.Format(time.RFC3339))}
	}
	return nil
}
