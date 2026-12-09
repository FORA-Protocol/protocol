package resolvers_test

// wellknownkeyresolver_singleflight_test.go — single-flight coalescing parity for
// the WellKnownKeyResolver JWKS fetch. Mirrors the WBA concurrent-refresh test
// (wbakeyresolver_debounce_test.go) and the TS/Python coalescing cases: the origin
// holds the leader's request on a harness.Gate while a concurrent burst of cold
// resolves piles onto the resolver's fetchSingle mutex, so the whole burst produces
// exactly ONE outbound JWKS GET, which the origin records.

import (
	"context"
	"crypto/ed25519"
	"sync"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// TestWellKnownKeyResolver_ConcurrentRefreshSingleflight pins the single-flight
// bound: a concurrent burst of resolves whose JWKS cache is cold coalesces to
// exactly ONE outbound fetch. The origin holds the leader's fetch on a gate; the
// followers park on fetchSingle until the leader fills the cache, so the whole
// burst produces a single GET.
func TestWellKnownKeyResolver_ConcurrentRefreshSingleflight(t *testing.T) {
	t.Parallel()
	pub := harness.Key(t, "wellknown-singleflight").Public

	origin := harness.AnsweringPeer(t, jwksAnswer(map[string]ed25519.PublicKey{"ex.v1": pub}))
	gate := harness.NewGate(t)
	origin.Hold("/keys", gate)

	r := resolvers.NewWellKnownKeyResolver(origin.URLFor("/keys"), resolvers.WellKnownOptions{
		RootCAs: origin.Trust,
		TTL:     time.Hour,
		Now:     func() time.Time { return wbaAnchor },
	})

	const burst = 12
	var wg sync.WaitGroup
	errs := make([]error, burst)
	got := make([]ed25519.PublicKey, burst)
	for i := range burst {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			got[i], errs[i] = r.Resolve(context.Background(), "ex.v1")
		}(i)
	}

	// The leader is parked in the origin holding fetchSingle; the followers coalesce
	// onto it. Release only after the leader has arrived.
	<-gate.Reached()
	gate.Open()
	wg.Wait()

	for i := range burst {
		if errs[i] != nil {
			t.Fatalf("concurrent resolve[%d]: %v", i, errs[i])
		}
		if !got[i].Equal(pub) {
			t.Fatalf("concurrent resolve[%d] returned the wrong key", i)
		}
	}
	if c := len(origin.Requests()); c != 1 {
		t.Fatalf("a concurrent burst of %d cold resolves must singleflight to exactly 1 JWKS fetch; got %d",
			burst, c)
	}
}
