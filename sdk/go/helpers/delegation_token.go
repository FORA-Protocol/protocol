package helpers

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"math"
	"strings"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/json"
	"github.com/go-jose/go-jose/v4/jwt"
)

// The decoding of one delegation token, through go-jose as every token of the SDK is
// read: the library parses the compact JWS and its protected header and decodes the
// claims, refusing duplicate members and trailing data. This file checks the header
// against the 1.0 profile and the claims against its table. Signatures are verified
// by the chain walk, not here.

// delegationAlgorithms are the alg values the parse admits, so the profile check can
// tell an algorithm it refuses (DelegationBadAlg) from a token that does not parse.
var delegationAlgorithms = []jose.SignatureAlgorithm{
	jose.EdDSA, algRFC9864, jose.HS256, jose.HS384, jose.HS512, jose.RS256, jose.RS384, jose.RS512,
	jose.ES256, jose.ES384, jose.ES512, jose.PS256, jose.PS384, jose.PS512, "none",
}

// decodeDelegationToken parses one compact JWS, checks its protected header and the
// shape of its claims, and leaves signature verification to the chain walk. index
// counts from the outer token; it is turned into a root-first token number only once
// the chain's depth is known, so refusals from here carry the position from the
// terminal token as a negative-free offset.
func decodeDelegationToken(raw string, index int) (*delegationToken, error) {
	// Positions in refusals count from the root; at decode time the depth is
	// unknown, so the position is reported later by the caller when possible.
	// Here the token number is 0 (chain as a whole) with the index in the detail.
	where := fmt.Sprintf("token %d from the outside", index)
	if err := lexicalGate(raw); err != nil {
		return nil, refuse(DelegationMalformed, 0, where+": "+err.Error())
	}
	parsed, err := jwt.ParseSigned(raw, delegationAlgorithms)
	if err != nil {
		return nil, refuse(DelegationMalformed, 0, where+": not a compact JWS: "+err.Error())
	}
	tok := &delegationToken{parsed: parsed}
	if err := readProtectedHeader(tok, parsed.Headers, where); err != nil {
		return nil, err
	}
	var claims delegationClaimSet
	if err := parsed.UnsafeClaimsWithoutVerification(&claims); err != nil || claims == nil {
		return nil, refuse(DelegationMalformed, 0, where+": payload is not one JSON object")
	}
	tok.claims = claims
	if err := checkDelegationClaims(tok, where); err != nil {
		return nil, err
	}
	return tok, nil
}

// delegationClaimSet is the claims object of a 1.0 token, decoded by go-jose's JSON
// package, which refuses duplicate members, with numbers kept as json.Number: a
// NumericDate past the range of a float64 is then a bad claim, not a payload that does
// not decode. go-jose has refused trailing data before it calls UnmarshalJSON.
type delegationClaimSet map[string]any

func (c *delegationClaimSet) UnmarshalJSON(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.SetNumberType(json.UnmarshalJSONNumber)
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return err
	}
	*c = m
	return nil
}

// readProtectedHeader checks the protected header: one signature whose alg and typ the
// profile allows, no crit and no b64. It records the jwk.
func readProtectedHeader(tok *delegationToken, headers []jose.Header, where string) error {
	if len(headers) != 1 {
		return refuse(DelegationMalformed, 0, where+": not one signature")
	}
	h := headers[0]
	if alg := jose.SignatureAlgorithm(h.Algorithm); alg != jose.EdDSA && alg != algRFC9864 {
		return refuse(DelegationBadAlg, 0, where+": alg must be EdDSA or Ed25519")
	}
	if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); typ != DelegationTokenType {
		return refuse(DelegationBadTyp, 0, where+": typ must be "+DelegationTokenType)
	}
	if _, has := h.ExtraHeaders["crit"]; has {
		return refuse(DelegationCritPresent, 0, where+": crit is not allowed")
	}
	// RFC 7797 unencoded payloads are not part of the profile; a b64 parameter
	// without crit is itself invalid under that RFC, and with crit it is caught
	// above, so its presence is malformed either way.
	if _, has := h.ExtraHeaders["b64"]; has {
		return refuse(DelegationMalformed, 0, where+": b64 is not allowed")
	}
	tok.jwk = h.JSONWebKey
	return nil
}

// checkDelegationClaims applies the claims table of the profile to one token:
// required claims present with the right types, no unknown top-level claim, no
// cap this verifier cannot enforce, no profile name inside fora_advisory.
func checkDelegationClaims(tok *delegationToken, where string) error {
	if err := checkClaimNames(tok.claims, where); err != nil {
		return err
	}
	if err := readIdentityClaims(tok, where); err != nil {
		return err
	}
	if err := readTimeClaims(tok, where); err != nil {
		return err
	}
	return readOptionalClaims(tok, where)
}

// checkClaimNames refuses a claim the profile does not allow, a cap this verifier
// cannot enforce, and a missing required claim.
func checkClaimNames(c map[string]any, where string) error {
	for name := range c {
		if !delegationClaims[name] {
			return refuse(DelegationUnknownClaim, 0, where+": unknown claim "+name)
		}
	}
	for _, capName := range delegationCaps {
		if _, has := c[capName]; has {
			return refuse(
				DelegationUnsupportedRestriction,
				0,
				where+": "+capName+" cannot be enforced by this verifier",
			)
		}
	}
	for _, name := range []string{"iss", "aud", "cnf", "exp"} {
		if _, has := c[name]; !has {
			return refuse(DelegationMissingClaim, 0, where+": "+name+" is required")
		}
	}
	return nil
}

// readIdentityClaims reads iss, aud and cnf.jkt.
func readIdentityClaims(tok *delegationToken, where string) error {
	c := tok.claims
	var ok bool
	if tok.iss, ok = c["iss"].(string); !ok || tok.iss == "" {
		return refuse(DelegationBadClaim, 0, where+": iss must be a non-empty string")
	}
	aud, err := readAudienceClaim(c["aud"], where)
	if err != nil {
		return err
	}
	tok.aud = aud
	cnf, ok := c["cnf"].(map[string]any)
	if !ok {
		return refuse(DelegationBadClaim, 0, where+": cnf must be an object")
	}
	if tok.jkt, ok = cnf["jkt"].(string); !ok {
		return refuse(DelegationBadClaim, 0, where+": cnf.jkt must be a string")
	}
	if raw, err := base64.RawURLEncoding.Strict().DecodeString(tok.jkt); err != nil || len(raw) != 32 {
		return refuse(DelegationBadClaim, 0, where+": cnf.jkt is not a base64url SHA-256 thumbprint")
	}
	return nil
}

// readAudienceClaim reads aud, a bare host or an array of them, as the set of
// recipient hosts under the one host comparison rule.
func readAudienceClaim(v any, where string) (map[Host]bool, error) {
	var auds []string
	switch v := v.(type) {
	case string:
		auds = []string{v}
	case []any:
		for _, e := range v {
			s, ok := e.(string)
			if !ok {
				return nil, refuse(DelegationBadClaim, 0, where+": aud entries must be strings")
			}
			auds = append(auds, s)
		}
	default:
		return nil, refuse(DelegationBadClaim, 0, where+": aud must be a string or an array of strings")
	}
	if len(auds) == 0 {
		return nil, refuse(DelegationBadClaim, 0, where+": aud must name at least one recipient")
	}
	set := map[Host]bool{}
	for _, a := range auds {
		h, err := ParseHost(a)
		if err != nil {
			return nil, refuse(DelegationBadClaim, 0, where+": aud entry is not a bare host: "+a)
		}
		set[h] = true
	}
	return set, nil
}

// readTimeClaims reads exp and, when present, nbf.
func readTimeClaims(tok *delegationToken, where string) error {
	c := tok.claims
	var ok bool
	if tok.exp, ok = numericDate(c["exp"]); !ok {
		return refuse(DelegationBadClaim, 0, where+": exp must be a finite number")
	}
	if v, has := c["nbf"]; has {
		if tok.nbf, ok = numericDate(v); !ok {
			return refuse(DelegationBadClaim, 0, where+": nbf must be a finite number")
		}
		tok.hasNbf = true
	}
	return nil
}

// readOptionalClaims reads jti, scope, fora_parent and fora_advisory when present.
func readOptionalClaims(tok *delegationToken, where string) error {
	c := tok.claims
	if v, has := c["jti"]; has {
		if s, ok := v.(string); !ok || s == "" {
			return refuse(DelegationBadClaim, 0, where+": jti must be a non-empty string")
		}
	}
	if v, has := c["scope"]; has {
		s, ok := v.(string)
		if !ok {
			return refuse(DelegationBadClaim, 0, where+": scope must be a string")
		}
		tok.scopes = strings.Fields(s)
	}
	if v, has := c["fora_parent"]; has {
		s, ok := v.(string)
		if !ok || s == "" {
			return refuse(DelegationBadClaim, 0, where+": fora_parent must be a non-empty string")
		}
		tok.parent = s
	}
	return checkAdvisory(c, where)
}

// checkAdvisory refuses a fora_advisory object that carries a name of the profile.
func checkAdvisory(c map[string]any, where string) error {
	v, has := c["fora_advisory"]
	if !has {
		return nil
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return refuse(DelegationBadClaim, 0, where+": fora_advisory must be an object")
	}
	for name := range obj {
		if delegationClaims[name] {
			return refuse(
				DelegationAdvisoryShadowsClaim,
				0,
				where+": fora_advisory carries the profile claim "+name,
			)
		}
	}
	return nil
}

// numericDate reads a NumericDate claim: a JSON number between 0 and
// MaxDelegationNumericDate. A value outside that range is finite but not a
// date this profile can return, so it is refused before any conversion.
func numericDate(v any) (float64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := n.Float64()
	if err != nil || math.IsInf(f, 0) || math.IsNaN(f) || f < 0 || f > MaxDelegationNumericDate {
		return 0, false
	}
	return f, true
}

// isBase64URL reports whether s holds only the unpadded base64url alphabet, the
// alphabet of a token segment and of a signature nonce. An empty s does.
func isBase64URL(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}
