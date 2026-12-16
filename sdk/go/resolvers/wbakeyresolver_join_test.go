package resolvers_test

// A lookup that arrives while a directory read for its host is running waits for that
// read, and is judged by what it returns, never by the copy the resolver held before.

import (
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// TestWBAKeyResolver_ALookupDuringTheFirstListReadWaitsForIt: a directory is cached only
// once its revocation list has been read. A second lookup that arrives while the first
// lookup's list read is held does not find a directory whose list is unread, which it
// would refuse as revocation_unevaluated: it waits for the shared read and gets the
// key. Both lookups share one directory read and one list read.
func TestWBAKeyResolver_ALookupDuringTheFirstListReadWaitsForIt(t *testing.T) {
	fx := newWBAFixture(t, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour), harness.OnPort443())
	fx.revoke(wbaAnchor) // the list revokes nothing
	gate := harness.NewGate(t)
	fx.origin.Hold(stack.RevocationPath, gate)
	r := wbaResolver(fx.origin.Trust)

	for i, err := range gate.CallTwice(t, resolving(fx.ctx(), r, fx.tp)) {
		if err != nil {
			t.Fatalf("lookup %d: %v, want the key", i+1, err)
		}
	}
	if d, l := fx.origin.DirectoryHits(), fx.origin.RevocationHits(); d != 1 || l != 1 {
		t.Fatalf("the lookups made %d directory and %d list reads, want 1 and 1", d, l)
	}
}

// TestWBAKeyResolver_LookupsDuringARotationBothGetTheNewKey: the directory rotates to a
// key the resolver's cached copy does not list. The first lookup for it refetches the
// directory. A second lookup for it, inside the debounce window while that refetch is
// held, starts no fetch of its own: it waits for the refetch and gets the new key, where
// answering from the old copy would refuse it as unknown_key.
func TestWBAKeyResolver_LookupsDuringARotationBothGetTheNewKey(t *testing.T) {
	fx := newWBAFixture(t, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
	origin, ctx := fx.origin, fx.ctx()
	r := wbaResolverTTL(origin.Trust, time.Hour, func() time.Time { return wbaAnchor })
	if _, err := r.Resolve(ctx, fx.tp); err != nil {
		t.Fatalf("precondition: the cached copy serves the old key: %v", err)
	}
	priv, jwk := newSigningKey("rotated.v2", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
	newTP := mustThumbprint(t, priv.Public().(ed25519.PublicKey))
	origin.Directory(marshalWBA(jwk))
	gate := harness.NewGate(t)
	origin.Hold(resolvers.WBADirectoryPath, gate)

	for i, err := range gate.CallTwice(t, resolving(ctx, r, newTP)) {
		if err != nil {
			t.Fatalf("lookup %d: %v, want the new key", i+1, err)
		}
	}
	if n := origin.DirectoryHits(); n != 2 {
		t.Fatalf("the directory was read %d times, want 2: the cached copy and one refetch", n)
	}
}

// resolving is one r.Resolve of keyID under ctx, reporting its error.
func resolving(ctx context.Context, r *resolvers.WBAKeyResolver, keyID string) func() error {
	return func() error {
		_, err := r.Resolve(ctx, keyID)
		return err
	}
}
