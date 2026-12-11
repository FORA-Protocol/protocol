package helpers

import (
	"crypto"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/cryptosigner"
	"github.com/go-jose/go-jose/v4/jwt"
)

// The JWT profile that profile 1.1's entitlement and presentation share, on
// github.com/go-jose/go-jose/v4. The library splits the compact token, decodes
// it, refuses duplicate member names and trailing data in the header and the
// claims, allows only the algorithms a call names, and verifies the signature
// through the verifier it is given; it never verifies with a key a header
// carries. This file adds the rules the library does not enforce:
//
//   - Go's base64 decoder skips CR and LF, and the library verifies over a
//     re-encoding of what it decoded, so each segment is checked to be canonical
//     unpadded base64url before the library reads it (lexicalGate).
//   - typ is compared as RFC 7515 section 4.1.9 states, kid is required, and a
//     header that carries a key (jwk, jku, x5u, x5c), crit or b64 is refused
//     (headerPolicy).
//   - alg EdDSA and Ed25519 (RFC 9864) both verify with the Ed25519 key, per
//     call, through edVerifier.
//
// A token's claims are checked by its claims type (entitlementClaims,
// presentationClaims), which is the only reader of a claim.

// EntitlementTokenType is the typ of an entitlement, and PresentationTokenType
// the typ of the presentation an agent packs its entitlements into.
const (
	EntitlementTokenType  = "fora-entitlement+jwt"
	PresentationTokenType = "fora-presentation+jwt"
)

// algRFC9864 is the fully specified name RFC 9864 registers for EdDSA over
// Ed25519. Verifiers accept it beside EdDSA; signers emit EdDSA.
const algRFC9864 jose.SignatureAlgorithm = "Ed25519"

// profileAlgorithms are the alg values a token may declare, under the 1.1 profile
// and the 1.0 delegation profile alike.
var profileAlgorithms = []jose.SignatureAlgorithm{jose.EdDSA, algRFC9864}

// isProfileAlg reports whether alg is one of profileAlgorithms.
func isProfileAlg(alg jose.SignatureAlgorithm) bool { return slices.Contains(profileAlgorithms, alg) }

// headerCrit is the crit header parameter.
const headerCrit jose.HeaderKey = "crit"

// extensionHeaders are the header parameters no token of either profile carries: crit,
// and b64, since RFC 7797 unencoded payloads are part of neither. A b64 without crit is
// itself invalid under that RFC.
var extensionHeaders = []jose.HeaderKey{headerCrit, "b64"}

// keyURLHeaders are the header parameters that point at a key, which a 1.1 header
// never carries.
var keyURLHeaders = []jose.HeaderKey{"jku", "x5u"}

// carriedHeader returns the first of names that h carries.
func carriedHeader(h jose.Header, names []jose.HeaderKey) (jose.HeaderKey, bool) {
	for _, name := range names {
		if _, ok := h.ExtraHeaders[name]; ok {
			return name, true
		}
	}
	return "", false
}

// profile is one token type: its typ and the reason a Format failure reports.
type profile struct {
	typ       string
	malformed CheckReason
}

var (
	entitlementProfile  = profile{typ: EntitlementTokenType, malformed: ReasonMalformedEntitlement}
	presentationProfile = profile{typ: PresentationTokenType, malformed: ReasonMalformedPresentation}
)

// parsedToken is a token that passed the lexical gate and the header policy,
// with its claims not yet verified.
type parsedToken struct {
	tok *jwt.JSONWebToken
	kid string
}

// parse reads raw as a token of this profile, without verifying it: the lexical
// gate, the library's compact parse with the profile's algorithms, the header
// policy, then the claims into each of dest. Every failure is the profile's
// Format failure.
func (p profile) parse(raw string, dest ...any) (*parsedToken, error) {
	if err := lexicalGate(raw); err != nil {
		return nil, p.refuse(err)
	}
	tok, err := jwt.ParseSigned(raw, profileAlgorithms)
	if err != nil {
		return nil, p.refuse(err)
	}
	kid, err := p.headerPolicy(tok.Headers)
	if err != nil {
		return nil, p.refuse(err)
	}
	if err := tok.UnsafeClaimsWithoutVerification(dest...); err != nil {
		return nil, p.refuse(err)
	}
	return &parsedToken{tok: tok, kid: kid}, nil
}

// verify checks the signature with key and decodes the verified claims into
// each of dest.
func (t *parsedToken) verify(key ed25519.PublicKey, dest ...any) error {
	if err := t.tok.Claims(edVerifier{key}, dest...); err != nil {
		return refuseCheck(ReasonBadSignature, "%v", err)
	}
	return nil
}

func (p profile) refuse(err error) error {
	return refuseCheck(p.malformed, "%v", err)
}

// lexicalGate refuses raw unless it is three non-empty segments of canonical
// unpadded base64url, separated by dots, at most MaxDelegationTokenBytes long.
func lexicalGate(raw string) error {
	if len(raw) > MaxDelegationTokenBytes {
		return fmt.Errorf("%d bytes, over the %d-byte limit", len(raw), MaxDelegationTokenBytes)
	}
	segments := strings.Split(raw, ".")
	if len(segments) != 3 {
		return errors.New("not a compact JWS")
	}
	for _, seg := range segments {
		if seg == "" || strings.ContainsAny(seg, "\r\n") {
			return errors.New("a segment is empty or holds a line break")
		}
		if _, err := base64.RawURLEncoding.Strict().DecodeString(seg); err != nil {
			return errors.New("a segment is not canonical unpadded base64url")
		}
	}
	return nil
}

// headerPolicy applies the header rules and returns the kid.
func (p profile) headerPolicy(headers []jose.Header) (string, error) {
	if len(headers) != 1 {
		return "", errors.New("not one signature")
	}
	h := headers[0]
	if h.JSONWebKey != nil {
		return "", errors.New("the header carries a key (jwk)")
	}
	// Certificates answers ErrMissingX5cHeader only when the header has no x5c; an
	// empty pool of roots keeps it from reading the system's.
	if _, err := h.Certificates(x509.VerifyOptions{Roots: x509.NewCertPool()}); !errors.Is(err, jose.ErrMissingX5cHeader) {
		return "", errors.New("the header carries a key (x5c)")
	}
	if name, ok := carriedHeader(h, keyURLHeaders); ok {
		return "", fmt.Errorf("the header carries %s", name)
	}
	if name, ok := carriedHeader(h, extensionHeaders); ok {
		return "", fmt.Errorf("the header carries %s", name)
	}
	typ, _ := h.ExtraHeaders[jose.HeaderType].(string)
	if !typMatches(typ, p.typ) {
		return "", fmt.Errorf("typ %q is not %s", typ, p.typ)
	}
	if h.KeyID == "" {
		return "", errors.New("kid is required")
	}
	return h.KeyID, nil
}

// typMatches compares a typ header with want as RFC 7515 section 4.1.9 states:
// case-insensitive, and a value without a "/" read as if "application/" were
// prepended.
func typMatches(got, want string) bool {
	g := strings.ToLower(got)
	if !strings.Contains(g, "/") {
		g = "application/" + g
	}
	return g == "application/"+want
}

// edVerifier verifies an Ed25519 signature for alg EdDSA or Ed25519, and refuses
// every other algorithm. The key decides the algorithm: it must be an Ed25519
// public key.
type edVerifier struct{ key ed25519.PublicKey }

func (v edVerifier) VerifyPayload(payload, signature []byte, alg jose.SignatureAlgorithm) error {
	if !isProfileAlg(alg) {
		return fmt.Errorf("alg %s is not EdDSA", alg)
	}
	if len(v.key) != ed25519.PublicKeySize || !ed25519.Verify(v.key, payload, signature) {
		return errors.New("the signature does not verify")
	}
	return nil
}

// signProfileToken signs claims as a token of typ with signer: compact
// serialization, alg EdDSA, and the RFC 7638 thumbprint of signer's public key
// as kid. The library writes the header and the claims with sorted members, and
// Ed25519 is deterministic, so the same input gives the same bytes.
func signProfileToken(typ string, signer crypto.Signer, claims any) (string, error) {
	pub, ok := signer.Public().(ed25519.PublicKey)
	if !ok {
		return "", refuseCheck(ReasonInvalidInput, "the signer's key is not an Ed25519 key")
	}
	kid, err := Thumbprint(pub)
	if err != nil {
		return "", refuseCheck(ReasonInvalidInput, "the signer's key: %v", err)
	}
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader(jose.HeaderKey("kid"), kid)
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: cryptosigner.Opaque(signer)}, opts)
	if err != nil {
		return "", refuseCheck(ReasonInvalidInput, "signer: %v", err)
	}
	raw, err := jwt.Signed(s).Claims(claims).Serialize()
	if err != nil {
		return "", refuseCheck(ReasonInvalidInput, "sign: %v", err)
	}
	return raw, nil
}
