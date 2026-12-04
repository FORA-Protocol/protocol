package helpers

// The delegation tests that read the clock or configure the audience, in a file of their
// own so that delegation_test.go stays under its length entry.

import (
	"crypto/ed25519"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

func TestVerifyDelegation_LeewayBoundaries(t *testing.T) {
	root := func(claims map[string]any) string {
		return mintChain(
			t,
			[]ed25519.PrivateKey{dIssuerPriv},
			dHolderPub,
			"marketdata.example",
			dAud,
			"quote:*",
			dExp,
			[]tokenSpec{{claims: claims}},
		)
	}
	now := float64(dNow.Unix())
	if _, err := dVerify(t, root(map[string]any{"exp": now - 59})); err != nil {
		t.Fatalf("59s past exp is inside the leeway: %v", err)
	}
	got, err := dVerify(t, root(map[string]any{"exp": now - 59}))
	if err != nil || !got.ExpiresAt.Before(dNow) {
		t.Fatalf("leeway must not extend the returned expiry: %v %v", got, err)
	}
	if _, err := dVerify(t, root(map[string]any{"nbf": now + 60})); err != nil {
		t.Fatalf("nbf 60s ahead is inside the leeway: %v", err)
	}
}

func TestVerifyDelegation_ZeroNowIsTheCurrentTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		expired := float64(harness.Wall().Add(-365 * 24 * time.Hour).Unix())
		in := dInput(
			t,
			mintChain(
				t,
				[]ed25519.PrivateKey{dIssuerPriv},
				dHolderPub,
				"marketdata.example",
				dAud,
				"quote:*",
				expired,
				[]tokenSpec{{}},
			),
		)
		in.Now = time.Time{}
		_, err := VerifyDelegation(in)
		wantFailure(t, err, DelegationExpired)
	})
}

func TestVerifyDelegation_BadAudienceConfiguration(t *testing.T) {
	in := dInput(t, "a.b.c")
	in.Audience = vectorio.ExchangeURL
	_, err := VerifyDelegation(in)
	if !errors.Is(err, ErrAudienceIdentity) || errors.Is(err, ErrDelegationInvalid) {
		t.Fatalf("a bad verifier identity is a configuration error, not a refusal: %v", err)
	}
}

// forgedChild is a child whose jwk and iss name the principal the root's cnf
// names, but whose signature was made with another key: linkage looks right
// and only the signature check can refuse it.
func forgedChild(t *testing.T) string {
	t.Helper()
	root := mintChain(
		t,
		[]ed25519.PrivateKey{dIssuerPriv},
		dPrincipalPub,
		"marketdata.example",
		dAud,
		"quote:*",
		dExp,
		[]tokenSpec{{}},
	)
	return signCompact(t, dOther,
		map[string]any{"alg": "EdDSA", "typ": DelegationTokenType, "jwk": publicJWK(dPrincipalPub)},
		map[string]any{
			"iss": mustThumbprint(t, dPrincipalPub), "aud": dAud, "exp": dExp,
			"cnf": map[string]any{"jkt": mustThumbprint(t, dHolderPub)}, "scope": "quote:*", "fora_parent": root,
		})
}
