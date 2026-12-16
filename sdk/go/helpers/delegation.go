package helpers

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"math"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// Delegation chain verification — the FORA holder-bound JWT profile.
//
// The profile is the "Delegation" section of the authentication page
// (website/src/content/docs/protocol/authentication.mdx); this file is its only
// implementation and the shared chain cases in testdata/delegation-chains.json
// are derived from the page, not from this code. A Delegation.token is one
// compact JWS whose every child carries its complete signed parent in the
// fora_parent claim; the root is verified with a key the caller configured, a
// child with the Ed25519 key in its own protected jwk header, which must hash to
// the parent's cnf.jkt. Nothing is fetched: trust is the caller's input.
//
// Why the signature is checked with crypto/ed25519 and not go-jose: RFC 9864
// registers the fully-specified alg value "Ed25519" and marks the polymorphic
// "EdDSA" deprecated, and the profile accepts both with an Ed25519 key. The
// pinned go-jose v4 knows only "EdDSA" and rejects "Ed25519" before any key is
// inspected, so a chain signed by a current issuer could never be verified
// through it. The compact serialization is three base64url segments, the
// signing input is the first two joined by ".", and an Ed25519 signature is 64
// bytes, so verifying the original bytes with the standard library is a few
// lines and needs no header rewrite. go-jose still parses the jwk header (it
// knows the OKP form and refuses other curves) and computes the RFC 7638
// thumbprint (Thumbprint), where it fits.

const (
	// MaxDelegationTokenBytes is the size limit of Delegation.token: the wire
	// rule bytes.max_len on the field, checked here again before any parsing and
	// on every embedded parent before it is decoded.
	MaxDelegationTokenBytes = 32768
	// MaxDelegationChainDepth is the most tokens a chain may hold, the root
	// included. A fifth token is never decoded.
	MaxDelegationChainDepth = 4
	// DelegationClockLeeway is the clock skew the exp and nbf checks allow. It
	// never extends the effective expiry the verifier returns.
	DelegationClockLeeway = 60 * time.Second
	// DelegationTokenType is the protected header typ every token must carry.
	DelegationTokenType = "fora-delegation+jwt"
	// MaxDelegationNumericDate is the largest exp or nbf the profile accepts:
	// 9999-12-31T23:59:59Z, the last second a protocol Timestamp can carry, so
	// the effective expiry the verifier returns always fits one. The smallest
	// is 0.
	MaxDelegationNumericDate = 253402300799
)

// TrustedIssuer is one configured root key and the issuer identity it belongs
// to. A root token verifies only with a key whose Identity equals its iss claim
// exactly; several entries may share an Identity while a key is being replaced.
type TrustedIssuer struct {
	Identity string
	Key      ed25519.PublicKey
}

// DelegationInput is everything VerifyDelegation reads. Trust, audience, holder
// and time all come from the caller; the verifier reaches nothing else.
type DelegationInput struct {
	// Token is Delegation.token: the complete chain as one compact JWS.
	Token []byte
	// TrustedIssuers are the configured root keys; in an Exchange they come from
	// the subscription record that owns the gated term.
	TrustedIssuers []TrustedIssuer
	// Audience is the verifier's own identity as a bare domain, the value the
	// Request recipient rule compares an aud entry with.
	Audience string
	// Holder is the RFC 7638 thumbprint of the key the request proved possession
	// of: the RFC 9421 request key on a direct call, the AgentAcceptance key on
	// a purchase a Broker relayed.
	Holder string
	// Now is the clock reading every token is checked against. A zero Now
	// means time.Now(); an explicitly supplied Now is used as given.
	Now time.Time
}

// VerifiedDelegation is the result of a chain that passed every check.
type VerifiedDelegation struct {
	// RootIssuer is the root token's iss, the identity of the trusted key that
	// verified it.
	RootIssuer string
	// Holder is the terminal token's cnf.jkt, equal to DelegationInput.Holder.
	Holder string
	// Scopes are the effective scopes: the terminal token's scope claim,
	// normalized. Nil when the terminal token grants no scoped access.
	Scopes []string
	// ExpiresAt is the earliest exp in the chain, without leeway. A gated offer
	// must not expire later than this.
	ExpiresAt time.Time
	// Depth is the number of tokens in the chain, the root included.
	Depth int
}

// DelegationFailure names why a chain was refused. Every value maps to
// DENIAL_REASON_DELEGATION_INVALID on the wire; the name is for the journal
// and for the shared chain cases.
type DelegationFailure string

// The reasons a delegation chain is refused, one per DelegationFailure value. The
// tokens are read through go-jose, which parses a protected jwk header with the rest of
// the header: a jwk go-jose cannot parse, such as one on a curve it does not support,
// makes the token DelegationMalformed, and DelegationBadJWK is a child with no jwk or
// with a parsed key that is not an Ed25519 public key.
const (
	DelegationOversized              DelegationFailure = "oversized"
	DelegationMalformed              DelegationFailure = "malformed"
	DelegationTooDeep                DelegationFailure = "too_deep"
	DelegationBadAlg                 DelegationFailure = "bad_alg"
	DelegationBadTyp                 DelegationFailure = "bad_typ"
	DelegationCritPresent            DelegationFailure = "crit_present"
	DelegationMissingClaim           DelegationFailure = "missing_claim"
	DelegationBadClaim               DelegationFailure = "bad_claim"
	DelegationUnknownClaim           DelegationFailure = "unknown_claim"
	DelegationUnsupportedRestriction DelegationFailure = "unsupported_restriction"
	DelegationAdvisoryShadowsClaim   DelegationFailure = "advisory_shadows_claim"
	DelegationUntrustedIssuer        DelegationFailure = "untrusted_issuer"
	DelegationBadSignature           DelegationFailure = "bad_signature"
	DelegationBadJWK                 DelegationFailure = "bad_jwk"
	DelegationJWKMismatch            DelegationFailure = "jwk_mismatch"
	DelegationChildIssuerMismatch    DelegationFailure = "child_issuer_mismatch"
	DelegationExpired                DelegationFailure = "expired"
	DelegationNotYetValid            DelegationFailure = "not_yet_valid"
	DelegationExpiryWidened          DelegationFailure = "expiry_widened"
	DelegationAudienceMismatch       DelegationFailure = "audience_mismatch"
	DelegationAudienceWidened        DelegationFailure = "audience_widened"
	DelegationScopeWidened           DelegationFailure = "scope_widened"
	DelegationHolderMismatch         DelegationFailure = "holder_mismatch"
)

// ErrDelegationInvalid is the sentinel every DelegationError unwraps to, so a
// caller can map any refusal to DENIAL_REASON_DELEGATION_INVALID with errors.Is.
var ErrDelegationInvalid = errors.New("helpers: delegation invalid")

// DelegationError is a refusal: which check failed, on which token (1 is the
// root, Depth is the terminal token; 0 when the chain as a whole is refused)
// and a short detail for the journal.
type DelegationError struct {
	Failure DelegationFailure
	Token   int
	Detail  string
}

func (e *DelegationError) Error() string {
	if e.Token == 0 {
		return fmt.Sprintf("helpers: delegation invalid: %s: %s", e.Failure, e.Detail)
	}
	return fmt.Sprintf("helpers: delegation invalid: %s on token %d: %s", e.Failure, e.Token, e.Detail)
}

func (e *DelegationError) Unwrap() error { return ErrDelegationInvalid }

func refuse(f DelegationFailure, token int, detail string) error {
	return &DelegationError{Failure: f, Token: token, Detail: detail}
}

// delegationClaims lists every claim the profile allows at the top level. Any
// other claim is a restriction the verifier cannot evaluate and is refused.
var delegationClaims = map[string]bool{
	"iss": true, "aud": true, "cnf": true, "exp": true, "nbf": true, "jti": true,
	"iat": true, "sub": true, "scope": true, "fora_parent": true, "fora_advisory": true,
	"fora_max_spend_cents": true, "fora_max_accesses": true, "fora_quota_period": true,
}

// delegationCaps are profile claims this verifier cannot enforce: it meters
// nothing, so a chain that carries one is refused rather than the cap dropped.
var delegationCaps = []string{"fora_max_spend_cents", "fora_max_accesses", "fora_quota_period"}

// delegationToken is one decoded token of the chain.
type delegationToken struct {
	parsed   *jwt.JSONWebToken // the token as go-jose parsed it, its signature unverified
	jwk      *jose.JSONWebKey  // protected jwk header, nil when absent
	claims   map[string]any
	iss      string
	aud      map[Host]bool // recipient hosts under the one host comparison rule
	jkt      string
	exp, nbf float64
	hasNbf   bool
	scopes   []string
	parent   string
}

// VerifyDelegation verifies a delegation chain against the profile and returns
// the verified grant. Every refusal is a *DelegationError that unwraps to
// ErrDelegationInvalid; the only other error is an unusable Audience, which is
// the verifier's own configuration, not the chain's fault.
func VerifyDelegation(in DelegationInput) (*VerifiedDelegation, error) {
	if !IsBareDomain(in.Audience) {
		return nil, fmt.Errorf("%w: %q", ErrAudienceIdentity, in.Audience)
	}
	if len(in.Token) > MaxDelegationTokenBytes {
		return nil, refuse(
			DelegationOversized,
			0,
			fmt.Sprintf("%d bytes, limit %d", len(in.Token), MaxDelegationTokenBytes),
		)
	}
	chain, err := decodeDelegationChain(string(in.Token))
	if err != nil {
		return nil, err
	}
	// Token numbers in refusals count from the root, so token i of chain is i+1.
	if err := verifyChainRoot(chain[0], in.TrustedIssuers); err != nil {
		return nil, err
	}
	if err := verifyChainLinks(chain); err != nil {
		return nil, err
	}
	earliest, err := checkChainValidity(chain, in)
	if err != nil {
		return nil, err
	}
	depth := len(chain)
	terminal := chain[depth-1]
	if in.Holder == "" || terminal.jkt != in.Holder {
		return nil, refuse(DelegationHolderMismatch, depth, "cnf.jkt is not the key the request proved possession of")
	}

	sec, frac := math.Modf(earliest)
	return &VerifiedDelegation{
		RootIssuer: chain[0].iss,
		Holder:     terminal.jkt,
		Scopes:     NormalizeScopes(terminal.scopes),
		ExpiresAt:  time.Unix(int64(sec), int64(frac*1e9)).UTC(),
		Depth:      depth,
	}, nil
}
