package helpers

import (
	"crypto/ed25519"
	"time"
)

// The limits a request verifier holds, whatever its options say. An option can only
// tighten one.
const (
	// MaxAcceptedSignatureLifetime is the longest declared window (expires −
	// created) a verifier accepts, for a request signature and for a delivery
	// proof. The signer's own limit, MaxSignatureLifetime, is shorter: another Web
	// Bot Auth signer may choose a longer window, and the draft allows up to 24
	// hours. A directory response signature has its own, longer windows and is not
	// held to this.
	MaxAcceptedSignatureLifetime = 24 * time.Hour
	// DefaultMaxSignatures is the hop budget of a verifier that sets none.
	DefaultMaxSignatures = 8
	// maxFutureSkew is how far a created timestamp may lead the verifier's clock at
	// most (replay defence). 300s matches the OAuth 2.0 reauth skew convention.
	maxFutureSkew = 300 * time.Second
)

// VerifyOptions tune VerifyRequest. The zero value is production-correct: Now
// defaults to the wall clock and every limit to its ceiling. Tests inject Now for
// determinism.
type VerifyOptions struct {
	Now time.Time
	// MaxFutureSkew tightens how far created may lead Now. 0, a negative value and
	// a value above 300 seconds all mean 300 seconds.
	MaxFutureSkew time.Duration
	// MaxSignatures is the hop budget, the number of signatures accepted on a
	// request. Every signature counts, whether or not it covers another. 0 or a
	// negative value means DefaultMaxSignatures, never unbounded; an Exchange sets
	// it to the max_intermediary_hops it publishes. A request carrying more
	// signatures is rejected with ErrTooManyHops before any signature is
	// cryptographically verified. Ignored by single-sig VerifyRequest.
	MaxSignatures int
	// MaxSignatureAge tightens a signature's declared lifetime (expires − created).
	// 0, a negative value and a value above MaxAcceptedSignatureLifetime all mean
	// that ceiling. A signature whose window exceeds the limit is rejected with
	// ErrSignatureLifetimeTooLong before the Ed25519 check.
	MaxSignatureAge time.Duration
}

// clockOr is now, or the wall clock when now is the zero value: a verifier never
// skips freshness for want of a clock.
func clockOr(now time.Time) time.Time {
	if now.IsZero() {
		return time.Now()
	}
	return now
}

// tighten is value when it lies in (0, ceiling], and ceiling otherwise.
func tighten[N ~int | ~int64](value, ceiling N) N {
	if value <= 0 || value > ceiling {
		return ceiling
	}
	return value
}

// VerifiedRequest carries the proven signature metadata. PublicKey is the key
// the signature verified against, carried so downstream consumers bind to the
// proven key (e.g. its RFC 7638 thumbprint as agent_id) rather than re-resolving
// the claimed KeyID.
//
// KeyDirectory is the URL of the signer's key directory, the one the
// Signature-Agent member this signature covers names and its keyid was resolved
// in: always https://<origin>/.well-known/http-message-signatures-directory, with
// a member that carried the bare origin completed to it. SignatureAgent is that
// directory's https origin, whose host is the signer's identity (Requester.domain).
// The resolved verify entrypoints hand the origin to the KeyResolver. The member
// is covered, so both are signed.
//
// Algorithm is the algorithm the signature verified under: the alg it declares,
// or "ed25519" when it declares none and the key decided it.
type VerifiedRequest struct {
	KeyID          string
	Algorithm      string
	Label          string
	Signature      string
	Created        int64
	Expires        int64
	PublicKey      ed25519.PublicKey
	SignatureAgent string
	KeyDirectory   string
}
