package helpers

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/canonicalsign"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/gowebpki/jcs"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// offerVerifyVector mirrors the OfferVerifyVector shape the TS/py core
// offer-verify parity suites read. The signed payload is
// JCS(protojson(offer with sig cleared)); offer_json is the FULL canonical
// proto-JSON of the SIGNED offer (signature + signature_algorithm present) so the
// port re-derives the signed bytes by clearing those two keys and re-running JCS,
// exactly as the Go oracle does. A tamper vector carries a signature that does not
// verify (offer mutated after signing) so the port lands it in Rejected.
type offerVerifyVector struct {
	Name              string          `json:"name"`
	Exchange          string          `json:"exchange"`
	ExchangePubB64URL string          `json:"exchange_pub_b64url"`
	OfferJSON         json.RawMessage `json:"offer_json"`
	NowUnix           int64           `json:"now_unix"`
	ExpectedVerified  bool            `json:"expected_verified"`
	// ExchangeSeedHex is the exchange offer-signing seed (fixedSeed 0x66), so a
	// sign-face port re-signs CanonicalOfferBytes(offer_json) and byte-matches
	// the signature already embedded in offer_json.
	ExchangeSeedHex string `json:"exchange_seed_hex"`
}

// offerVerifyDoc is the {"vectors":[...]} wrapper the offer-verify suites read,
// carrying the canonicalization marker so a reader cannot confuse it with a
// deterministic-protobuf form.
type offerVerifyDoc struct {
	Canonicalization string              `json:"canonicalization"`
	Vectors          []offerVerifyVector `json:"vectors"`
}

// offerCanonicalProtoJSON renders offer to the SAME pinned proto-JSON the signer
// canonicalizes over (snake_case, enums-as-names, omit-unpopulated). Emitting the
// vector's offer_json through the identical option set is what lets the port
// reproduce JCS(protojson(offer)) byte-for-byte.
func offerCanonicalProtoJSON(t *testing.T, offer *forav1.Offer) json.RawMessage {
	t.Helper()
	pj, err := canonicalsign.JSONOptions.Marshal(offer)
	if err != nil {
		t.Fatalf("offer proto-JSON marshal: %v", err)
	}
	// Re-key through JCS so the committed offer_json is itself canonical and stable
	// across protojson's non-deterministic whitespace/ordering (the port clears sig
	// + re-JCS-es regardless, but a canonical stored form keeps the vector file
	// deterministic under the drift gate).
	canon, err := jcs.Transform(pj)
	if err != nil {
		t.Fatalf("offer_json JCS: %v", err)
	}
	return json.RawMessage(canon)
}

const (
	offerVectorExchange = vectorio.CorpusExchangeHost
	offerVectorNow      = int64(1_700_000_100)
	offerVectorExpiry   = int64(1_700_000_900) // after now → not expired
)

// offerVectorEmitter signs each vector's offer with one Exchange key.
type offerVectorEmitter struct {
	seed []byte
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

// emit signs offer in place and records the verdict the real verifier reaches
// against the pinned clock. tamper mutates the offer AFTER signing, so the recorded
// verdict is a genuine reject.
func (e offerVectorEmitter) emit(
	t *testing.T, name string, offer *forav1.Offer, tamper func(*forav1.Offer),
) offerVerifyVector {
	t.Helper()
	offer.Exchange = offerVectorExchange
	sig, err := SignOffer(e.priv, offer)
	if errors.Is(err, ErrOfferTermPriced) {
		// SignOffer refuses a priced term, so a vector that carries one is
		// signed over the same canonical bytes directly: the signature is
		// genuine, and the verdict must come from the term check alone.
		payload, cerr := CanonicalOfferBytes(offer)
		if cerr != nil {
			t.Fatalf("%s: canonical offer: %v", name, cerr)
		}
		sig, err = hex.EncodeToString(ed25519.Sign(e.priv, payload)), nil
	}
	if err != nil {
		t.Fatalf("%s: sign offer: %v", name, err)
	}
	offer.Signature = sig
	offer.SignatureAlgorithm = OfferSignatureAlgorithm
	if tamper != nil {
		tamper(offer)
	}
	verifyErr := VerifyOffer(offer, offer.GetSignature(), e.pub)
	// Freshness is fail-closed and mirrors core.Verifier.expired: a missing
	// expires_at is expired (not eternal); a present bound is inclusive at now.
	expired := offer.GetExpiresAt() == nil || offer.GetExpiresAt().AsTime().Before(time.Unix(offerVectorNow, 0))
	// The offer's term carries no pricing, and an estimate a metered offer
	// states is positive (core.Verifier's last two checks).
	termErr := CheckOfferTermsUnpriced(offer)
	estimateErr := CheckMeteredEstimate(offer)
	return offerVerifyVector{
		Name:              name,
		Exchange:          offerVectorExchange,
		ExchangePubB64URL: b64urlNoPad(e.pub),
		OfferJSON:         offerCanonicalProtoJSON(t, offer),
		NowUnix:           offerVectorNow,
		ExpectedVerified:  verifyErr == nil && !expired && termErr == nil && estimateErr == nil,
		ExchangeSeedHex:   hex.EncodeToString(e.seed),
	}
}

// buildOfferVerifyVectors signs a MATRIX of offers with the REAL Go SignOffer and
// records, for each, the canonical proto-JSON, the exchange offer-signing pubkey,
// and the verdict the real VerifyOffer + expiry gate reaches. The matrix exercises
// the hard JCS encodings: minimal / Struct-ext-with->1-
// key (recursive key-sort) / two Timestamps / repeated terms+attestations+enum /
// a tamper negative.
func buildOfferVerifyVectors(t *testing.T) []offerVerifyVector {
	t.Helper()
	seed := fixedSeed(0x66)
	priv, pub := harness.KeyFromSeedBytes(seed).Pair()
	e := offerVectorEmitter{seed: seed, priv: priv, pub: pub}
	return slices.Concat(
		signedOfferVectors(t, e),
		freshnessOfferVectors(t, e),
		meteredOfferVectors(t, e),
		pricedTermOfferVectors(t, e),
		missingExpiryOfferVectors(t, e),
	)
}

// futureExpiry is the expires_at of an offer that has not expired. A conformant offer
// is always minted now+TTL, so every positive (verified) fixture carries one; the
// freshness dimension has vectors of its own.
func futureExpiry() *timestamppb.Timestamp {
	return timestamppb.New(time.Unix(offerVectorExpiry, 0).UTC())
}

// signedOfferVectors exercise the canonical encoding and the signature itself.
func signedOfferVectors(t *testing.T, e offerVectorEmitter) []offerVerifyVector {
	t.Helper()
	future := futureExpiry()

	minimal := &forav1.Offer{OfferId: "offer-minimal", ExpiresAt: future}

	structExt, err := structpb.NewStruct(map[string]any{
		// >1 key, intentionally NOT in sorted order, to force JCS recursive key-sort.
		"zebra":  "last",
		"alpha":  "first",
		"nested": map[string]any{"y": 2.0, "x": 1.0},
	})
	if err != nil {
		t.Fatalf("struct ext: %v", err)
	}
	structExtOffer := &forav1.Offer{OfferId: "offer-struct", Ext: structExt, ExpiresAt: future}

	twoTimestamps := &forav1.Offer{
		OfferId:   "offer-two-ts",
		ExpiresAt: timestamppb.New(time.Unix(offerVectorExpiry, 0).UTC()),
		DataAsOf:  timestamppb.New(time.Unix(1_699_990_000, 0).UTC()),
	}

	repeated := &forav1.Offer{
		OfferId:        "offer-repeated",
		ExpiresAt:      future,
		DeliveryMethod: forav1.DeliveryMethod_DELIVERY_METHOD_DIRECT,
		Pricing: &forav1.Pricing{
			Model:             forav1.PricingModel_PRICING_MODEL_PER_UNIT,
			Rate:              "0.05",
			Currency:          "USD",
			EstimatedQuantity: proto.Int32(1),
		},
		Terms: []*forav1.LicenseTerm{
			{Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED, Scopes: []string{"ai-train", "ai-infer"}},
			{Semantics: forav1.TermSemantics_TERM_SEMANTICS_REFERENCE_ONLY, Scopes: []string{"resell"}},
		},
		Attestations: []*forav1.ResourceAttestation{
			{Verifier: "verifier.example", Keyid: "v1", Uri: "https://verifier.example/a"},
			{Verifier: "verifier2.example", Keyid: "v2", Uri: "https://verifier2.example/b"},
		},
		IabCategories: []string{"IAB1", "IAB2"},
	}

	return []offerVerifyVector{
		e.emit(t, "minimal", minimal, nil),
		e.emit(t, "struct_ext_multi_key", structExtOffer, nil),
		e.emit(t, "two_timestamps", twoTimestamps, nil),
		e.emit(t, "repeated_terms_enum", repeated, nil),
		// tamper_negative: sign a clean offer, then bump the price. The stored
		// signature no longer matches the (tampered) offer_json, so the port rejects.
		e.emit(t, "tamper_negative", &forav1.Offer{
			OfferId:   "offer-tamper",
			ExpiresAt: future,
			Pricing:   &forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_FLAT, Rate: "1.00", Currency: "USD"},
		}, func(o *forav1.Offer) {
			o.Pricing.Rate = "999.00" // mutate AFTER signing → signature invalid
		}),
	}
}

// freshnessOfferVectors lock the fail-closed expiry verdict against the injected clock.
func freshnessOfferVectors(t *testing.T, e offerVectorEmitter) []offerVerifyVector {
	t.Helper()
	return []offerVerifyVector{
		// --- Freshness dimension: every port must agree token-for-token on
		// the expires_at verdict against the injected clock. These lock the
		// fail-closed contract so a port cannot silently regress to fail-open. ---

		// fresh_at_now_inclusive: expires_at == now. Inclusive boundary → verified.
		e.emit(t, "fresh_at_now_inclusive", &forav1.Offer{
			OfferId:   "offer-fresh-now",
			ExpiresAt: timestamppb.New(time.Unix(offerVectorNow, 0).UTC()),
		}, nil),

		// expired_past: valid signature, expires_at strictly before now → rejected
		// on freshness (not signature).
		e.emit(t, "expired_past", &forav1.Offer{
			OfferId:   "offer-expired",
			ExpiresAt: timestamppb.New(time.Unix(offerVectorNow-100, 0).UTC()),
		}, nil),
	}
}

// meteredOfferVectors cover the estimate a metered offer may state.
func meteredOfferVectors(t *testing.T, e offerVectorEmitter) []offerVerifyVector {
	t.Helper()
	future := futureExpiry()
	return []offerVerifyVector{
		// --- Metered estimate dimension: a PER_UNIT offer may state an
		// estimated_quantity on its own pricing or none. One it states is
		// positive, or every port rejects the offer even though its signature
		// and expiry are good. ---

		// metered_with_estimate: the metered shape with an estimate.
		e.emit(t, "metered_with_estimate", &forav1.Offer{
			OfferId:   "offer-metered",
			ExpiresAt: future,
			Pricing:   meteredVectorPricing(proto.Int32(2500)),
			Terms:     []*forav1.LicenseTerm{{Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED}},
		}, nil),
		// metered_without_estimate: no estimate at all. The estimate is
		// optional, and the purchase charges one unit → verified.
		e.emit(t, "metered_without_estimate", &forav1.Offer{
			OfferId:   "offer-metered-no-estimate",
			ExpiresAt: future,
			Pricing:   meteredVectorPricing(nil),
		}, nil),
		// metered_zero_estimate: a stated estimate of zero is not positive → rejected.
		e.emit(t, "metered_zero_estimate", &forav1.Offer{
			OfferId:   "offer-metered-zero-estimate",
			ExpiresAt: future,
			Pricing:   meteredVectorPricing(proto.Int32(0)),
		}, nil),
		// metered_term_estimate_only: the term is PER_UNIT and carries an estimate,
		// the offer's own pricing does not. An offer's term carries no pricing, so
		// the priced term alone rejects it, whatever its estimate → rejected.
		e.emit(t, "metered_term_estimate_only", &forav1.Offer{
			OfferId:   "offer-metered-term-only",
			ExpiresAt: future,
			Terms: []*forav1.LicenseTerm{
				{
					Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED,
					Pricing:   meteredVectorPricing(proto.Int32(2500)),
				},
			},
		}, nil),
	}
}

// pricedTermOfferVectors cover the one place an offer states its price.
func pricedTermOfferVectors(t *testing.T, e offerVectorEmitter) []offerVerifyVector {
	t.Helper()
	future := futureExpiry()
	return []offerVerifyVector{
		// --- One price dimension: an offer states its price once, in
		// Offer.pricing, and its term carries none. Every port rejects a priced
		// term even when its signature and expiry are good. ---

		// term_priced_same_as_offer: the term repeats the offer's own FLAT price
		// exactly → still rejected; agreement does not make a second copy valid.
		e.emit(t, "term_priced_same_as_offer", &forav1.Offer{
			OfferId:   "offer-term-priced",
			ExpiresAt: future,
			Pricing:   &forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_FLAT, Rate: "1.00", Currency: "USD"},
			Terms: []*forav1.LicenseTerm{
				{
					Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED,
					Pricing: &forav1.Pricing{
						Model:    forav1.PricingModel_PRICING_MODEL_FLAT,
						Rate:     "1.00",
						Currency: "USD",
					},
				},
			},
		}, nil),
		// term_unpriced_flat: the conformant shape, a FLAT offer selling a term
		// with no pricing → verified.
		e.emit(t, "term_unpriced_flat", &forav1.Offer{
			OfferId:   "offer-term-unpriced",
			ExpiresAt: future,
			Pricing:   &forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_FLAT, Rate: "1.00", Currency: "USD"},
			Terms:     []*forav1.LicenseTerm{{Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED}},
		}, nil),
		// flat_without_estimate: a non-metered offer needs no estimate → verified.
		e.emit(t, "flat_without_estimate", &forav1.Offer{
			OfferId:   "offer-flat",
			ExpiresAt: future,
			Pricing:   &forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_FLAT, Rate: "1.00", Currency: "USD"},
		}, nil),
	}
}

// missingExpiryOfferVectors is the offer with no bound at all.
func missingExpiryOfferVectors(t *testing.T, e offerVectorEmitter) []offerVerifyVector {
	t.Helper()
	return []offerVerifyVector{
		// missing_expires_at: valid signature, NO expires_at. Fail-closed → rejected.
		// This is the fail-open hole the freshness rows close: a port that returns "fresh"
		// on a missing bound admits an unbounded bearer offer and breaks here.
		e.emit(t, "missing_expires_at", &forav1.Offer{
			OfferId: "offer-no-expiry",
		}, nil),
	}
}

// meteredVectorPricing is a PER_UNIT price per token with the given estimate
// (nil leaves it unset).
func meteredVectorPricing(estimate *int32) *forav1.Pricing {
	return &forav1.Pricing{
		Model: forav1.PricingModel_PRICING_MODEL_PER_UNIT, Rate: "0.00002", Currency: "USD",
		Unit: proto.String("tokens"), EstimatedQuantity: estimate,
	}
}
