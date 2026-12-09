package resolvers_test

// A lookup that arrives while a directory read for its host is running waits for that
// read, and is judged by what it returns, never by the copy the resolver held before.

import (
	"context"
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

	first := resolveAsync(fx.ctx(), r, fx.tp)
	<-gate.Reached()
	second := resolveAsync(fx.ctx(), r, fx.tp)
	harness.RequireWaiting(t, second)
	gate.Open()

	for name, done := range map[string]<-chan error{"first": first, "second": second} {
		if err := <-done; err != nil {
			t.Fatalf("the %s lookup: %v, want the key", name, err)
		}
	}
	if d, l := fx.origin.DirectoryHits(), fx.origin.RevocationHits(); d != 1 || l != 1 {
		t.Fatalf("the lookups made %d directory and %d list reads, want 1 and 1", d, l)
	}
}

// resolveAsync starts r.Resolve of keyID under ctx and delivers its error.
func resolveAsync(ctx context.Context, r *resolvers.WBAKeyResolver, keyID string) <-chan error {
	done := make(chan error, 1)
	go func() {
		_, err := r.Resolve(ctx, keyID)
		done <- err
	}()
	return done
}
