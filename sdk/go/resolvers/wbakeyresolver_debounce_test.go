package resolvers_test

// wbakeyresolver_debounce_test.go — anti-amplification: the
// unknown-thumbprint force-refresh is throttled to one directory fetch per
// SyncDebounce window per host, and a concurrent burst coalesces to one
// in-flight fetch via singleflight. Because the resolver runs BEFORE the ed25519
// check and the fetch host is the caller-supplied Signature-Agent, an
// unauthenticated caller must not be able to drive N outbound GETs with N
// unknown-thumbprint requests.
//
// Parity contract (go/ts/python): a fetch-COUNTING origin + an INJECTED clock
// assert the SAME rate/count bound — a burst of N unknown lookups yields a
// bounded (independent-of-N) fetch count; the window resumes after SyncDebounce;
// a concurrent burst singleflights to one fetch. Reuses newSigningKey,
// mustThumbprint and wbaAnchor from wba_keys_test.go, and marshalWBA from
// wba_origin_test.go (same package); the origin is a stack.Origin, which counts its
// directory fetches, and a harness.Gate holds them.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// knownKeyOrigin starts an origin serving a directory that holds one key, valid
// from an hour before wbaAnchor on, and returns it with that key's thumbprint.
func knownKeyOrigin(t *testing.T) (*stack.Origin, string) {
	t.Helper()
	priv, jwk := newSigningKey("known.v1", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(1000*time.Hour))
	origin := stack.NewOrigin(t)
	origin.Directory(marshalWBA(jwk))
	return origin, mustThumbprint(t, priv.Public().(ed25519.PublicKey))
}

// ── Test: burst bound + window resume ────────────────────────────────────────

// TestWBAKeyResolver_UnknownThumbprintBurstDebounced pins the anti-amplification
// invariant: after the directory is primed, a burst of N unknown-thumbprint
// resolves for one host issues exactly ONE forced directory fetch (independent
// of N), and a further lookup after the SyncDebounce window fetches again.
//
// RED before the fix: the unknown path force-fetches on every miss, so the burst
// yields N (=50) fetches, not 1.
func TestWBAKeyResolver_UnknownThumbprintBurstDebounced(t *testing.T) {
	t.Parallel()
	origin, knownTP := knownKeyOrigin(t)

	now := wbaAnchor
	ctx := helpers.WithSignatureAgent(context.Background(), origin.URL)
	r := resolvers.NewWBAKeyResolver(resolvers.WBAKeyResolverOptions{
		RootCAs:      origin.Trust,
		TTL:          time.Hour,
		SyncDebounce: 5 * time.Second,
		Now:          func() time.Time { return now },
	})

	// Prime the directory cache with a known key (no force-refresh), then note the
	// count so the burst measures only forced fetches.
	if _, err := r.Resolve(ctx, knownTP); err != nil {
		t.Fatalf("prime resolve: %v", err)
	}
	primed := origin.DirectoryHits()

	const burst = 50
	for i := range burst {
		_, err := r.Resolve(ctx, fmt.Sprintf("unknown-thumbprint-%d", i))
		if !errors.Is(err, helpers.ErrUnknownKey) {
			t.Fatalf("burst[%d]: want ErrUnknownKey, got %v", i, err)
		}
	}
	if got := origin.DirectoryHits() - primed; got != 1 {
		t.Fatalf("burst of %d unknown lookups must force exactly 1 directory fetch (anti-amplification); got %d",
			burst, got)
	}

	// Advance past the debounce window (still within TTL): the next unknown lookup
	// is allowed one more forced refresh.
	now = wbaAnchor.Add(6 * time.Second)
	if _, err := r.Resolve(ctx, "unknown-after-window"); !errors.Is(err, helpers.ErrUnknownKey) {
		t.Fatalf("post-window resolve: want ErrUnknownKey, got %v", err)
	}
	if got := origin.DirectoryHits() - primed; got != 2 {
		t.Fatalf("a lookup after the debounce window must fetch again (count 2); got %d", got)
	}
}

// ── Test: concurrent burst singleflights to one fetch ────────────────────────

// TestWBAKeyResolver_ConcurrentRefreshSingleflight pins the singleflight bound:
// a concurrent burst of resolves for one host whose directory cache is cold
// coalesces to exactly ONE in-flight fetch. The origin holds the leader's fetch
// on a gate; the followers park inside singleflight until the leader completes,
// so the whole burst produces a single outbound GET.
func TestWBAKeyResolver_ConcurrentRefreshSingleflight(t *testing.T) {
	t.Parallel()
	origin, knownTP, gate, ctx, r := heldDirectory(t)

	const burst = 12
	var wg sync.WaitGroup
	errs := make([]error, burst)
	for i := range burst {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = r.Resolve(ctx, knownTP)
		}(i)
	}

	// The leader is parked in the origin holding the singleflight slot; the
	// followers coalesce onto it. Release only after the leader has arrived.
	<-gate.Reached()
	gate.Open()
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent resolve[%d]: %v", i, err)
		}
	}
	if got := origin.DirectoryHits(); got != 1 {
		t.Fatalf("a concurrent burst of %d cold resolves must singleflight to exactly 1 fetch; got %d",
			burst, got)
	}
}

// TestWBAKeyResolver_LeaderCancellationDoesNotFailWaiters: the shared directory fetch
// does not end with the context of the caller that started it, so a caller that asks
// for the same host while it runs, with a live context of its own, still gets the key,
// and the burst makes one fetch.
func TestWBAKeyResolver_LeaderCancellationDoesNotFailWaiters(t *testing.T) {
	t.Parallel()
	origin, knownTP, gate, ctx, r := heldDirectory(t)
	leaderCtx, cancelLeader := context.WithCancel(ctx)
	leader := make(chan error, 1)
	go func() {
		_, err := r.Resolve(leaderCtx, knownTP)
		leader <- err
	}()
	<-gate.Reached()
	waiter := make(chan error, 1)
	go func() {
		_, err := r.Resolve(ctx, knownTP)
		waiter <- err
	}()
	cancelLeader()
	if err := <-leader; !errors.Is(err, context.Canceled) {
		t.Fatalf("the caller whose context ended: %v, want context.Canceled", err)
	}
	gate.Open()
	if err := <-waiter; err != nil {
		t.Fatalf("a caller with a live context must still get the key: %v", err)
	}
	if got := origin.DirectoryHits(); got != 1 {
		t.Fatalf("the burst made %d fetches, want 1", got)
	}
}

// heldDirectory is an origin serving a directory that lists one known key, holding each
// directory read at the returned gate until the test opens it, with a context naming
// that directory and a resolver at wbaAnchor whose cache outlives the test.
func heldDirectory(t *testing.T) (*stack.Origin, string, *harness.Gate, context.Context, *resolvers.WBAKeyResolver) {
	t.Helper()
	origin, knownTP := knownKeyOrigin(t)
	gate := harness.NewGate(t)
	origin.Hold(resolvers.WBADirectoryPath, gate)
	ctx := helpers.WithSignatureAgent(context.Background(), origin.URL)
	return origin, knownTP, gate, ctx, wbaResolverTTL(origin.Trust, time.Hour, func() time.Time { return wbaAnchor })
}
