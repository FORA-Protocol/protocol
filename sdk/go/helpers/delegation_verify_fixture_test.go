package helpers

// The verification input, the failure check and the forged chain that the delegation
// verification tests share.

import (
	"errors"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

func dInput(t *testing.T, token string) DelegationInput {
	t.Helper()
	return DelegationInput{
		Token:          []byte(token),
		TrustedIssuers: []TrustedIssuer{{Identity: "marketdata.example", Key: dIssuerPub}},
		Audience:       vectorio.ExchangeHost,
		Holder:         mustThumbprint(t, dHolderPub),
		Now:            dNow,
	}
}

func dVerify(t *testing.T, token string) (*VerifiedDelegation, error) {
	t.Helper()
	return VerifyDelegation(dInput(t, token))
}

func wantFailure(t *testing.T, err error, f DelegationFailure) {
	t.Helper()
	var de *DelegationError
	if !errors.As(err, &de) {
		t.Fatalf("want DelegationError %s, got %v", f, err)
	}
	if de.Failure != f {
		t.Fatalf("want failure %s, got %s (%v)", f, de.Failure, err)
	}
	if !errors.Is(err, ErrDelegationInvalid) {
		t.Fatal("DelegationError must unwrap to ErrDelegationInvalid")
	}
}

// forgedChild is a child whose jwk and iss name the principal the root's cnf
// names, but whose signature was made with another key: linkage looks right
// and only the signature check can refuse it.
func forgedChild(t *testing.T) string {
	t.Helper()
	root := dChain(dIssuerPriv).heldBy(dPrincipalPub).mint(t)
	return signCompact(t, dOther,
		map[string]any{"alg": "EdDSA", "typ": DelegationTokenType, "jwk": publicJWK(dPrincipalPub)},
		map[string]any{
			"iss": mustThumbprint(t, dPrincipalPub), "aud": dAud, "exp": dExp,
			"cnf": map[string]any{"jkt": mustThumbprint(t, dHolderPub)}, "scope": "quote:*", "fora_parent": root,
		})
}
