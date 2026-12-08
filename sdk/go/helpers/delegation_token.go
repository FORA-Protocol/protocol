package helpers

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strings"
)

// The decoding of one delegation token: the compact JWS, its protected header and the
// claims table of the profile. Signatures are verified by the chain walk, not here.

// decodeDelegationToken splits one compact JWS, checks its protected header
// and the shape of its claims, and leaves signature verification to the chain
// walk. index counts from the outer token; it is turned into a root-first
// token number only once the chain's depth is known, so refusals from here
// carry the position from the terminal token as a negative-free offset.
func decodeDelegationToken(raw string, index int) (*delegationToken, error) {
	// Positions in refusals count from the root; at decode time the depth is
	// unknown, so the position is reported later by the caller when possible.
	// Here the token number is 0 (chain as a whole) with the index in the detail.
	where := fmt.Sprintf("token %d from the outside", index)
	tok, hdrBytes, payload, err := splitDelegationJWS(raw, where)
	if err != nil {
		return nil, err
	}
	if err := readProtectedHeader(tok, hdrBytes, where); err != nil {
		return nil, err
	}
	if err := readClaimsObject(tok, payload, where); err != nil {
		return nil, err
	}
	if err := checkDelegationClaims(tok, where); err != nil {
		return nil, err
	}
	return tok, nil
}

// splitDelegationJWS splits a compact JWS into its three segments, decodes them, and
// returns the token holding the signing input and the signature, with the protected
// header and the payload still to be read.
func splitDelegationJWS(raw, where string) (tok *delegationToken, hdrBytes, payload []byte, err error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, nil, nil, refuse(DelegationMalformed, 0, where+": not a compact JWS")
	}
	// Go's base64 decoder skips CR and LF, so the alphabet is checked by hand:
	// a segment is base64url without padding and nothing else, so the bytes
	// the signature covers are exactly the bytes that were read.
	for _, seg := range parts {
		if seg == "" || !isBase64URL(seg) {
			return nil, nil, nil, refuse(DelegationMalformed, 0, where+": a segment is not unpadded base64url")
		}
	}
	hdrBytes, err = base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		return nil, nil, nil, refuse(DelegationMalformed, 0, where+": protected header is not base64url")
	}
	payload, err = base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return nil, nil, nil, refuse(DelegationMalformed, 0, where+": payload is not base64url")
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, nil, nil, refuse(DelegationMalformed, 0, where+": signature is not 64 base64url bytes")
	}
	tok = &delegationToken{signingInput: []byte(parts[0] + "." + parts[1]), signature: sig}
	return tok, hdrBytes, payload, nil
}

// readProtectedHeader checks the protected header: a JSON object whose alg and typ the
// profile allows, and whose other members readHeaderMembers checks. It records alg on tok.
func readProtectedHeader(tok *delegationToken, hdrBytes []byte, where string) error {
	var hdr map[string]json.RawMessage
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr == nil {
		return refuse(DelegationMalformed, 0, where+": protected header is not a JSON object")
	}
	if err := json.Unmarshal(hdr["alg"], &tok.alg); err != nil || (tok.alg != "EdDSA" && tok.alg != "Ed25519") {
		return refuse(DelegationBadAlg, 0, where+": alg must be EdDSA or Ed25519")
	}
	var typ string
	if err := json.Unmarshal(hdr["typ"], &typ); err != nil || typ != DelegationTokenType {
		return refuse(DelegationBadTyp, 0, where+": typ must be "+DelegationTokenType)
	}
	return readHeaderMembers(tok, hdr, where)
}

// readHeaderMembers refuses the header members the profile does not allow, crit and b64,
// and records the jwk.
func readHeaderMembers(tok *delegationToken, hdr map[string]json.RawMessage, where string) error {
	if _, has := hdr["crit"]; has {
		return refuse(DelegationCritPresent, 0, where+": crit is not allowed")
	}
	// RFC 7797 unencoded payloads are not part of the profile; a b64 parameter
	// without crit is itself invalid under that RFC, and with crit it is caught
	// above, so its presence is malformed either way.
	if _, has := hdr["b64"]; has {
		return refuse(DelegationMalformed, 0, where+": b64 is not allowed")
	}
	if jwk, has := hdr["jwk"]; has {
		tok.jwk = jwk
	}
	return nil
}

// readClaimsObject decodes the payload into tok.claims.
//
// The payload is exactly one JSON object: json.Unmarshal would refuse
// trailing bytes, but the decoder is needed for UseNumber, and a decoder
// stops after the first value, so the rest of the input is checked by hand.
func readClaimsObject(tok *delegationToken, payload []byte, where string) error {
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	if err := dec.Decode(&tok.claims); err != nil || tok.claims == nil {
		return refuse(DelegationMalformed, 0, where+": payload is not a JSON object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return refuse(DelegationMalformed, 0, where+": payload carries bytes after the JSON object")
	}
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
