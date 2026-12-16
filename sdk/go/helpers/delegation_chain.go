package helpers

import (
	"crypto/ed25519"
	"fmt"
	"math"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/clock"
)

// The walks of a delegation chain, which VerifyDelegation runs in order: decode the
// tokens from the terminal one inward, verify the root against the configured keys,
// verify each child against its parent, then judge time, attenuation and audience.

// decodeDelegationChain decodes the chain root first. It walks inward: the outer token
// is the terminal one, the innermost the root. Depth and size are checked before each
// nested decode, so a fifth token or an oversized parent is never parsed.
func decodeDelegationChain(raw string) ([]*delegationToken, error) {
	var outerFirst []*delegationToken
	for {
		tok, err := decodeDelegationToken(raw, len(outerFirst))
		if err != nil {
			return nil, err
		}
		outerFirst = append(outerFirst, tok)
		if tok.parent == "" {
			break
		}
		if len(outerFirst) >= MaxDelegationChainDepth {
			return nil, refuse(DelegationTooDeep, 0, fmt.Sprintf("more than %d tokens", MaxDelegationChainDepth))
		}
		if len(tok.parent) > MaxDelegationTokenBytes {
			return nil, refuse(DelegationOversized, 0, "embedded parent exceeds the token size limit")
		}
		raw = tok.parent
	}
	depth := len(outerFirst)
	chain := make([]*delegationToken, depth) // root first
	for i, tok := range outerFirst {
		chain[depth-1-i] = tok
	}
	return chain, nil
}

// verifyChainRoot checks the root against a configured key whose identity is the
// root's iss, and nothing else.
func verifyChainRoot(root *delegationToken, trusted []TrustedIssuer) error {
	var keys []ed25519.PublicKey
	for _, ti := range trusted {
		if ti.Identity == root.iss && len(ti.Key) == ed25519.PublicKeySize {
			keys = append(keys, ti.Key)
		}
	}
	if len(keys) == 0 {
		return refuse(DelegationUntrustedIssuer, 1, fmt.Sprintf("no configured key for issuer %q", root.iss))
	}
	for _, k := range keys {
		if root.verifiedBy(k) {
			return nil
		}
	}
	return refuse(DelegationBadSignature, 1, "root signature does not verify with the configured key")
}

// verifyChainLinks checks the children, outward from the root.
func verifyChainLinks(chain []*delegationToken) error {
	for i := 1; i < len(chain); i++ {
		if err := verifyChainLink(chain[i], chain[i-1], i+1); err != nil {
			return err
		}
	}
	return nil
}

// verifyChainLink checks one child against its parent: the protected jwk is the
// signing key, it must hash to the parent's cnf.jkt, and the child's iss is that
// thumbprint. n is the child's token number.
func verifyChainLink(tok, parent *delegationToken, n int) error {
	if tok.jwk == nil {
		return refuse(DelegationBadJWK, n, "child carries no protected jwk header")
	}
	pub, ok := tok.jwk.Key.(ed25519.PublicKey)
	if !ok || !tok.jwk.IsPublic() {
		return refuse(DelegationBadJWK, n, "protected jwk is not an Ed25519 public key")
	}
	thumb, err := Thumbprint(pub)
	if err != nil {
		return refuse(DelegationBadJWK, n, err.Error())
	}
	if thumb != parent.jkt {
		return refuse(DelegationJWKMismatch, n, "protected jwk is not the key the parent's cnf.jkt names")
	}
	if tok.iss != thumb {
		return refuse(DelegationChildIssuerMismatch, n, "iss is not the thumbprint of the signing key")
	}
	if !tok.verifiedBy(pub) {
		return refuse(DelegationBadSignature, n, "signature does not verify with the protected jwk")
	}
	return nil
}

// verifiedBy reports whether key verifies the token's signature, through go-jose with
// the profile's Ed25519 verifier.
func (tok *delegationToken) verifiedBy(key ed25519.PublicKey) bool {
	var claims map[string]any
	return tok.parsed.Claims(edVerifier{key}, &claims) == nil
}

// checkChainValidity judges, on every token, time, then attenuation against the
// parent, then audience, and returns the earliest exp of the chain. The clock is
// read once so every token is judged against the same instant.
func checkChainValidity(chain []*delegationToken, in DelegationInput) (float64, error) {
	instant := clock.At(in.Now)
	now := float64(instant.Unix()) + float64(instant.Nanosecond())/1e9
	leeway := DelegationClockLeeway.Seconds()
	want, _ := ParseHost(in.Audience) // VerifyDelegation refused an audience that does not parse
	earliest := math.Inf(1)
	for i, tok := range chain {
		n := i + 1
		if err := checkTokenWindow(tok, n, now, leeway); err != nil {
			return 0, err
		}
		earliest = math.Min(earliest, tok.exp)
		if i > 0 {
			if err := checkAttenuation(tok, chain[i-1], n); err != nil {
				return 0, err
			}
		}
		if !tok.aud[want] {
			return 0, refuse(DelegationAudienceMismatch, n, "aud does not name this recipient")
		}
	}
	return earliest, nil
}

// checkTokenWindow refuses a token that has expired or is not yet valid at now.
func checkTokenWindow(tok *delegationToken, n int, now, leeway float64) error {
	if now >= tok.exp+leeway {
		return refuse(DelegationExpired, n, "exp has passed")
	}
	if tok.hasNbf && now < tok.nbf-leeway {
		return refuse(DelegationNotYetValid, n, "nbf is in the future")
	}
	return nil
}

// checkAttenuation refuses a child that widens its parent's expiry, audience or scope.
func checkAttenuation(tok, parent *delegationToken, n int) error {
	if tok.exp > parent.exp {
		return refuse(DelegationExpiryWidened, n, "exp is later than the parent's")
	}
	for a := range tok.aud {
		if !parent.aud[a] {
			return refuse(DelegationAudienceWidened, n, "aud names a recipient the parent did not")
		}
	}
	if !ScopesSubset(tok.scopes, parent.scopes) {
		return refuse(DelegationScopeWidened, n, "scope is not covered by the parent's")
	}
	return nil
}
