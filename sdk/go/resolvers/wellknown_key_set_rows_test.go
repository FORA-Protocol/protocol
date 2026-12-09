package resolvers_test

// The wellknown-key-set corpus's row type and the resolution each row drives. The emitter
// writes the rows and the replay reads them, so they sit in a file that declares no test
// (ADR-003 rule 5).

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// wellKnownKeySetVector is one JWK Set served at the fixed URL of a WellKnownKeyResolver,
// the key ID resolved through it, and the key it hands out.
type wellKnownKeySetVector struct {
	Name string `json:"name"`
	// Keys is the set's keys member, as served.
	Keys []keySetMember `json:"keys"`
	// Kid is the key ID resolved.
	Kid string `json:"kid"`
	// Resolved is the x of the key handed out, or empty when the set holds no usable key
	// under Kid, which the resolver answers as it answers for an empty set: the unknown-key
	// miss (Go helpers.ErrUnknownKey, Python None, TypeScript undefined).
	Resolved string `json:"resolved"`
	// Outcome is accepted: the set is read, and each key in it is decided on its own.
	Outcome string `json:"outcome"`
}

// keySetMember is one key of a served JWK Set.
type keySetMember struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
}

func (v wellKnownKeySetVector) rowName() string    { return v.Name }
func (v wellKnownKeySetVector) rowOutcome() string { return v.Outcome }

// ed25519Member is the key set member of pub under kid, its x the base64url of pub.
func ed25519Member(kid string, pub []byte) keySetMember {
	return keySetMember{Kid: kid, Kty: "OKP", Crv: "Ed25519", X: base64.RawURLEncoding.EncodeToString(pub)}
}

// resolveFromKeySet serves the JWK Set v lists, resolves v.Kid through a
// WellKnownKeyResolver at the set's URL, and returns the outcome in the corpus format
// (vectorio.OutcomeOf). The key handed out must be the one v names; a kid that resolves to
// no key is the unknown-key miss, which hands out nothing and is no refusal.
func resolveFromKeySet(t *testing.T, v wellKnownKeySetVector) string {
	t.Helper()
	origin := harness.AnsweringPeer(t, harness.JSON(map[string]any{"keys": v.Keys}))
	r := resolvers.NewWellKnownKeyResolver(origin.URL, resolvers.WellKnownOptions{RootCAs: origin.Trust})
	pub, err := r.Resolve(context.Background(), v.Kid)
	if errors.Is(err, helpers.ErrUnknownKey) {
		err = nil
	}
	if got := base64.RawURLEncoding.EncodeToString(pub); err == nil && got != v.Resolved {
		t.Fatalf("%s: the resolver handed out %q, the row names %q", v.Name, got, v.Resolved)
	}
	return vectorio.OutcomeOf(t, v.Name, err, helpers.RefusalReason)
}
