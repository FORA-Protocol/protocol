package resolvers_test

// The resolvers whose concurrent calls share one read of a peer, each run through the
// harness's shared-read scenarios (harness.RunSharedReadScenarios).

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// TestResolversShareOneRead: on each resolver face, a burst of callers makes one read,
// the first caller's end does not end the read the others wait for, and a caller's own
// deadline ends its wait.
func TestResolversShareOneRead(t *testing.T) {
	for name, newFace := range map[string]func(*testing.T) harness.SharedRead{
		"endpoint resolver":        endpointFace,
		"WBA key resolver":         wbaKeyFace,
		"well-known key resolver":  wellKnownKeyFace,
		"entitlement key resolver": entitlementKeyFace,
	} {
		t.Run(name, func(t *testing.T) { harness.RunSharedReadScenarios(t, newFace) })
	}
}

// endpointFace resolves the endpoint an origin's fora.json names, its manifest read held.
func endpointFace(t *testing.T) harness.SharedRead {
	srv := stack.NewOrigin(t)
	ep := srv.URL + "/fora.v1.ExchangeService"
	srv.Manifest(map[string]any{"ver": helpers.WellKnownManifestVersion, "endpoint": ep})
	gate := harness.NewGate(t)
	srv.Hold(helpers.WellKnownPath, gate)
	r := endpointResolver(srv.Peer)
	return harness.SharedRead{
		Call: func(ctx context.Context) error {
			got, err := r.ResolveEndpoint(ctx, srv.Host)
			return wrongAnswer(err, got == ep)
		},
		Gate:  gate,
		Reads: func() int { return int(srv.ManifestHits()) },
	}
}

// wbaKeyFace resolves the key a WBA directory lists, its directory read held.
func wbaKeyFace(t *testing.T) harness.SharedRead {
	fx := newWBAFixture(t, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
	gate := harness.NewGate(t)
	fx.origin.Hold(resolvers.WBADirectoryPath, gate)
	r := wbaResolverTTL(fx.origin.Trust, time.Hour, func() time.Time { return wbaAnchor })
	return harness.SharedRead{
		Call: func(ctx context.Context) error {
			got, err := r.Resolve(helpers.WithSignatureAgent(ctx, fx.origin.URL), fx.tp)
			return wrongAnswer(err, got.Equal(fx.priv.Public()))
		},
		Gate:  gate,
		Reads: func() int { return int(fx.origin.DirectoryHits()) },
	}
}

// wellKnownKeyFace resolves a key of the JWK Set at a well-known URL, its read held.
func wellKnownKeyFace(t *testing.T) harness.SharedRead {
	pub := harness.Key(t, "shared-read-wellknown").Public
	origin := harness.AnsweringPeer(t, jwksAnswer(ed25519Member("ex.v1", pub)))
	gate := harness.NewGate(t)
	origin.Hold("/keys", gate)
	r := resolvers.NewWellKnownKeyResolver(origin.URLFor("/keys"), resolvers.WellKnownOptions{
		RootCAs: origin.Trust, TTL: time.Hour, Now: func() time.Time { return wbaAnchor },
	})
	return harness.SharedRead{
		Call: func(ctx context.Context) error {
			got, err := r.Resolve(ctx, "ex.v1")
			return wrongAnswer(err, got.Equal(pub))
		},
		Gate:  gate,
		Reads: func() int { return len(origin.Requests()) },
	}
}

// entitlementKeyFace resolves the key an issuer's entitlement key directory lists, its
// directory read held.
func entitlementKeyFace(t *testing.T) harness.SharedRead {
	o := stack.NewIssuer(t, wbaAnchor)
	gate := harness.NewGate(t)
	o.Hold(resolvers.EntitlementKeyDirectoryPath, gate)
	r := entitlementResolver(o, func() time.Time { return wbaAnchor }, nil)
	return harness.SharedRead{
		Call: func(ctx context.Context) error {
			got, err := r.Key(ctx, o.Iss, o.Listed.GetKid())
			return wrongAnswer(err, got.Public.Equal(o.Key.Public))
		},
		Gate:  gate,
		Reads: func() int { return int(o.EntitlementKeyHits()) },
	}
}

// wrongAnswer is err, or, for a call that succeeded, an error when its answer was not
// the one the face serves.
func wrongAnswer(err error, right bool) error {
	if err == nil && !right {
		return errors.New("the call succeeded with a wrong answer")
	}
	return err
}
