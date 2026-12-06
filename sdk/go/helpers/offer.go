package helpers

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/canonicalsign"
	"google.golang.org/protobuf/proto"
)

// Offer authenticity (reference-implementation ADR-020 §4, fora.proto Offer.signature). An Exchange signs
// the canonical serialization of an Offer; an agent SHOULD verify it before
// selecting or executing. Until this SDK no client verified received offers — a
// malicious Broker or MITM could steer selection with doctored terms that only
// fail later at execute. VerifyOffer is the building block the {verified,
// rejected} split (the L2 Discover/Resolve surface) is built on.

// OfferSignatureAlgorithm is the JOSE/JWA algorithm identifier advertised on signed offers
// (Offer.signature_algorithm). Always EdDSA for Ed25519.
const OfferSignatureAlgorithm = "EdDSA"

// ErrOfferSignatureInvalid signals offer verification failure (wrong key or a
// tampered payload — price, terms, expiry, …).
var ErrOfferSignatureInvalid = errors.New("helpers: offer signature invalid")

// reasonOfferSignatureInvalid is the reason token of an offer whose signature does not verify
// under the key (see RefusalReason); a signature that is no hex at all reports bad_signature_hex.
const reasonOfferSignatureInvalid = "offer_signature_invalid"

// ErrOfferTermPriced signals an offer whose term carries pricing. An offer
// states its price once, in Offer.pricing, and the term it sells carries none
// (fora.proto Offer, the offer.terms.pricing_unset rule): a second copy could
// disagree with the first, and nothing would say which one is charged.
var ErrOfferTermPriced = errors.New("helpers: an offer's term carries pricing; the offer's price is Offer.pricing")

// CheckOfferTermsUnpriced returns ErrOfferTermPriced when any term of offer
// carries pricing, and nil otherwise. It is the offer.terms.pricing_unset rule
// as a standalone check, for a signer or a verifier that runs without wire
// validation.
func CheckOfferTermsUnpriced(offer *forav1.Offer) error {
	if offer == nil {
		return errors.New("helpers: offer is nil")
	}
	for i, t := range offer.GetTerms() {
		if t.GetPricing() != nil {
			return &RefusalError{Reason: "offer_term_priced", Err: fmt.Errorf("%w (terms[%d])", ErrOfferTermPriced, i)}
		}
	}
	return nil
}

// SignOffer signs the canonical serialization of offer with priv and returns
// the hex-encoded Ed25519 signature for the Offer.signature field. It refuses
// an offer whose term carries pricing (ErrOfferTermPriced): the Exchange moves
// a term's price into Offer.pricing when it builds the offer, so a priced term
// is an offer built wrong, and a signature over it would only be refused by
// every verifier.
func SignOffer(priv ed25519.PrivateKey, offer *forav1.Offer) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", fmt.Errorf(
			"helpers: ed25519 private key must be %d bytes, got %d",
			ed25519.PrivateKeySize,
			len(priv),
		)
	}
	if err := CheckOfferTermsUnpriced(offer); err != nil {
		return "", err
	}
	payload, err := CanonicalOfferBytes(offer)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(ed25519.Sign(priv, payload)), nil
}

// VerifyOffer verifies signatureHex against offer using pub. It checks signature
// integrity only; the expires-at-in-the-past policy ("MUST reject an offer whose
// expires_at is in the past") is enforced by the caller's {verified, rejected}
// selection layer, not here.
func VerifyOffer(offer *forav1.Offer, signatureHex string, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("helpers: ed25519 public key must be %d bytes, got %d", ed25519.PublicKeySize, len(pub))
	}
	sig, err := hex.DecodeString(signatureHex)
	if err != nil {
		// Malformed encoding is a signature-verification failure like any
		// other: callers branch on the sentinel (errors.Is), and a garbage
		// signature must land on the same rejected path as a forged one.
		return &RefusalError{
			Reason: "bad_signature_hex",
			Err:    fmt.Errorf("%w: decode hex: %s", ErrOfferSignatureInvalid, err.Error()),
		}
	}
	payload, err := CanonicalOfferBytes(offer)
	if err != nil {
		if errors.Is(err, ErrUnknownFields) {
			// An offer carrying fields this build cannot render is refused on the
			// SAME path as a forged one. Callers branch on the sentinel to map a
			// rejection to its denial reason, and "someone appended bytes to a
			// signed offer" is a signature failure, not an internal fault. BOTH
			// sentinels are wrapped: the denial mapping resolves through the first,
			// a caller wanting the specific reason gets the second.
			return &RefusalError{Reason: reasonOfferSignatureInvalid, Err: fmt.Errorf("%w: %w", ErrOfferSignatureInvalid, err)}
		}
		return err
	}
	if !ed25519.Verify(pub, payload, sig) {
		return &RefusalError{Reason: reasonOfferSignatureInvalid, Err: ErrOfferSignatureInvalid}
	}
	return nil
}

// CanonicalOfferBytes returns the exact canonical byte sequence an Offer's
// signature is computed over: the ENTIRE Offer (pricing, terms, expires_at, …)
// with ONLY the signature and signature_algorithm fields cleared, per
// fora.proto Offer.signature. The returned bytes are byte-identical to what
// SignOffer signs and VerifyOffer verifies over — persist them to re-verify an
// Offer signature verbatim, independent of how the canonical form, or the Offer
// message, later evolves.
//
// Re-verification also needs the persisted Offer.signature and the signer's trusted
// public key: these bytes are the signed message, necessary but not by themselves
// sufficient. A passing signature proves only that the key holder signed THESE bytes,
// so a caller weighing them as evidence must also parse them and match their content
// against the transaction in question.
//
// The canonical form is RFC 8785 JCS over canonical proto-JSON —
// JCS(protojson(offer with sig cleared)) — rendered under the option set the
// Offer.signature comment in fora.proto defines normatively: snake_case proto field
// names, enums as name strings, unpopulated fields omitted. That definition, not
// this implementation, is what lets any language (Go/TS/Python) reproduce the exact
// signed bytes without a protobuf binary codec.
//
// expires_at is covered (only signature/signature_algorithm are cleared), so a
// relaying Broker cannot extend or shorten a signed offer's TTL under an
// otherwise-valid signature.
//
// An Offer carrying UNKNOWN fields at ANY depth is REFUSED (ErrUnknownFields) rather
// than rendered — proto-JSON emits only what the schema defines, so those bytes would
// silently drop the unknown content. The rule, and the depths it reaches, are stated
// once in the fora.proto Offer.signature comment; it is not restated here. VerifyOffer
// surfaces the refusal wrapped in ErrOfferSignatureInvalid, since a message that
// arrived carrying extra bytes is a tampered Offer, not an internal fault.
func CanonicalOfferBytes(offer *forav1.Offer) ([]byte, error) {
	if offer == nil {
		return nil, errors.New("helpers: offer is nil")
	}
	clone, ok := proto.Clone(offer).(*forav1.Offer)
	if !ok {
		return nil, errors.New("helpers: offer clone type mismatch")
	}
	clone.Signature = ""
	clone.SignatureAlgorithm = ""
	return canonicalsign.Render(clone)
}
