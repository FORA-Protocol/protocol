package core

import (
	"context"
	"errors"
	"time"

	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/clock"
)

// ErrOfferExpired signals an offer whose expires_at is in the past. Verification
// is fail-closed on freshness as well as signature: an expired offer is rejected
// even if its signature is genuine (reference-implementation ADR-020 §4 "verify everything").
var ErrOfferExpired = errors.New("fora: offer expires_at is in the past")

// VerifiedOffer wraps an Offer that has passed the SDK's fail-closed verification
// (genuine exchange signature, not expired). This comment states what the type
// guarantees; the other comments that name the compile guard refer to it.
//
//   - Its wrapped field is UNEXPORTED and it has no exported constructor, so a
//     composite literal that sets the offer does not compile: a VerifiedOffer that
//     carries an offer comes only from a Verifier. Client.Execute, ExecuteBatch and
//     BrokerClient.Execute take nothing else, which is the compile guard
//     (reference-implementation ADR-020 §4).
//   - Its zero value, core.VerifiedOffer{}, is legal Go and carries no offer. Go
//     cannot refuse a zero value at compile time, so the purchase verbs refuse it
//     before sending ("item N carries no offer").
//   - It holds its own copy of the offer it was minted from, and Offer returns a
//     copy, so the offer an application passed in or read out cannot change what a
//     purchase sends.
type VerifiedOffer struct {
	offer *forav1.Offer
}

// Offer returns a copy of the wrapped *forav1.Offer for read access (id, pricing,
// terms), or nil when the VerifiedOffer carries none. Changing the copy does not
// change the VerifiedOffer: what a purchase sends is the offer as it was minted.
func (v VerifiedOffer) Offer() *forav1.Offer { return proto.CloneOf(v.offer) }

// RejectedOffer is an offer the Verifier could NOT accept: the wrapped Offer plus
// the Reason it failed (signature invalid, expired, no resolvable key, a metered
// offer whose stated estimate is not positive). It is
// VISIBLE — the application learns which offers failed and why — and it cannot be
// bought: nothing turns it into a VerifiedOffer.
type RejectedOffer struct {
	Offer  *forav1.Offer
	Reason error
}

// Result is the fail-closed {verified, rejected} contract every discover/resolve
// call returns. Neither list is silently dropped: a caller can act on Verified and
// inspect Rejected (count + reason). It is the shape all three SDKs return; Go
// and TypeScript add the VerifiedOffer compile guard on top.
type Result struct {
	Verified []VerifiedOffer
	Rejected []RejectedOffer
}

// Verifier runs the per-offer authenticity + freshness check over the L1
// helpers.VerifyOffer primitive, keyed through the injected KeyResolver (the same
// interface the request-signature face resolves through). It is PURE apart from
// the resolver IO — no state, no clock beyond the injected now. It is transport-
// neutral: a plain net/http or grpc-go caller composes it directly, without any
// Connect binding. It has no mode: every offer is verified.
type Verifier struct {
	resolver helpers.KeyResolver
	now      func() time.Time
}

// NewVerifier builds a Verifier from the offer KeyResolver and the clock; a nil
// now means time.Now. It is the transport-neutral constructor the Connect
// client composes (and any non-Connect consumer can use directly): the Verifier's
// unexported fields are not composite-literal-constructible across packages, so
// this constructor is the sole way to build one outside package core.
func NewVerifier(resolver helpers.KeyResolver, now func() time.Time) Verifier {
	return Verifier{resolver: resolver, now: clock.Or(now)}
}

// Sort splits offers into verified and rejected. Each offer is
// verified against its resolved exchange key and its expiry — a failure of either
// lands it in Rejected with the reason. An offer whose term carries pricing is
// rejected too (helpers.ErrOfferTermPriced), and so is a metered offer that
// states an estimate of zero or less (helpers.ErrMeteredEstimateNotPositive). A
// metered offer that states no estimate is not rejected for it: the estimate is
// optional.
func (v Verifier) Sort(ctx context.Context, offers []*forav1.Offer) Result {
	res := Result{}
	for _, off := range offers {
		// The copy is what is checked and what a VerifiedOffer holds, so the caller's
		// own offer can change afterwards without changing what was verified.
		held := proto.CloneOf(off)
		if err := v.check(ctx, held); err != nil {
			res.Rejected = append(res.Rejected, RejectedOffer{Offer: off, Reason: err})
			continue
		}
		res.Verified = append(res.Verified, VerifiedOffer{offer: held})
	}
	return res
}

// check verifies a single offer: resolve the exchange offer-signing key, verify the
// signature, enforce the not-in-the-past expiry, require the offer's term to carry
// no pricing, and require an estimate a metered offer states to be positive. Any step failing
// rejects the offer (fail-closed) — including
// an unresolvable key, so an offer the client cannot key is rejected
// rather than trusted.
func (v Verifier) check(ctx context.Context, off *forav1.Offer) error {
	pub, err := v.resolver.Resolve(ctx, off.GetExchange())
	if err != nil {
		return err
	}
	if err := helpers.VerifyOffer(off, off.GetSignature(), pub); err != nil {
		return err
	}
	if expired(off, v.now()) {
		return &helpers.RefusalError{Reason: "offer_expired", Err: ErrOfferExpired}
	}
	// An offer states its price once, in Offer.pricing; a term carrying a second
	// copy could disagree with it (fora.proto Offer). Wire validation refuses it
	// too, but a Verifier also runs without it.
	if err := helpers.CheckOfferTermsUnpriced(off); err != nil {
		return err
	}
	// A metered offer may state no estimate, but one it states is positive: a
	// zero estimate would fix a ceiling of nothing (fora.proto Offer, the
	// offer.metered.estimate_positive rule). Wire validation refuses it too, but
	// a Verifier also runs without it.
	if err := helpers.CheckMeteredEstimate(off); err != nil {
		return err
	}
	return nil
}

// expired reports whether off is stale on freshness grounds. Fail-closed: an
// offer that carries NO expires_at is treated as expired, not eternal — FORA
// offers are minted at discovery as now+TTL, so a missing bound is malformed
// bearer state, never an open-ended grant. A present expires_at is inclusive:
// now == expires_at is still fresh, only strictly-before is expired. The wire
// Timestamp is always UTC (protobuf Timestamp.AsTime()), so there is no
// host-local-vs-UTC ambiguity here — the string-parsing ports must match it.
func expired(off *forav1.Offer, now time.Time) bool {
	ts := off.GetExpiresAt()
	if ts == nil {
		return true
	}
	return ts.AsTime().Before(now)
}
