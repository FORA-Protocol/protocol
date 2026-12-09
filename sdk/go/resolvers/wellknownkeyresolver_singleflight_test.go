package resolvers_test

// wellknownkeyresolver_singleflight_test.go — single-flight coalescing parity for
// the WellKnownKeyResolver JWKS fetch. Mirrors the WBA concurrent-refresh test
// (wbakeyresolver_debounce_test.go) and the TS/Python coalescing cases: the origin
// holds the leader's request on a harness.Gate while a concurrent burst of cold
// resolves waits for that one read, so the whole burst produces exactly ONE outbound
// JWKS GET, which the origin records. The shared read outlives the caller that
// started it, and each caller waits under its own context.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// TestWellKnownKeyResolver_ConcurrentRefreshSingleflight pins the single-flight
// bound: a concurrent burst of resolves whose JWKS cache is cold coalesces to
// exactly ONE outbound fetch. The origin holds the leader's fetch on a gate; the
// followers wait for that fetch, or find the cache it filled, so the whole burst
// produces a single GET.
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

	// The leader's read is held in the origin; the followers coalesce onto it.
	// Release only after the leader has arrived.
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

// TestWellKnownKeyResolver_leaderCancellationDoesNotPoisonWaiters: the caller that
// started the shared read walking away does not fail the read. A waiter with a live
// context still gets the key, from the same one GET.
func TestWellKnownKeyResolver_leaderCancellationDoesNotPoisonWaiters(t *testing.T) {
	pub := harness.Key(t, "wellknown-leader-cancel").Public
	origin := harness.AnsweringPeer(t, jwksAnswer(map[string]ed25519.PublicKey{"ex.v1": pub}))
	gate := harness.NewGate(t)
	origin.Hold("/keys", gate)
	r := resolvers.NewWellKnownKeyResolver(origin.URLFor("/keys"), resolvers.WellKnownOptions{
		RootCAs: origin.Trust, TTL: time.Hour, Now: func() time.Time { return wbaAnchor },
	})

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _, _ = r.Resolve(leaderCtx, "ex.v1") }()

	// The waiter starts once the leader's read is held: it waits for that read or, if
	// it starts late, finds the keys the read cached.
	<-gate.Reached()
	waited := make(chan error, 1)
	go func() {
		got, err := r.Resolve(context.Background(), "ex.v1")
		if err == nil && !got.Equal(pub) {
			err = errors.New("the waiter got the wrong key")
		}
		waited <- err
	}()

	cancelLeader()
	gate.Open()

	<-done
	if err := <-waited; err != nil {
		t.Fatalf("a waiter with a live context must still get the key: %v", err)
	}
	if c := len(origin.Requests()); c != 1 {
		t.Errorf("the origin was read %d times, want 1: the leader's cancellation must not end the shared read", c)
	}
}

// TestWellKnownKeyResolver_honoursTheCallersOwnDeadline: a caller whose deadline ends
// while another caller's read is held stops waiting then, with its own deadline as the
// reason.
func TestWellKnownKeyResolver_honoursTheCallersOwnDeadline(t *testing.T) {
	origin := harness.AnsweringPeer(t, jwksAnswer(map[string]ed25519.PublicKey{}))
	gate := harness.NewGate(t)
	origin.Hold("/keys", gate)
	r := resolvers.NewWellKnownKeyResolver(origin.URLFor("/keys"), resolvers.WellKnownOptions{
		RootCAs: origin.Trust, TTL: time.Hour, Now: func() time.Time { return wbaAnchor },
	})

	go func() { _, _ = r.Resolve(context.Background(), "ex.v1") }()
	<-gate.Reached()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := harness.Wall()
	_, err := r.Resolve(ctx, "ex.v1")
	elapsed := time.Since(start)

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v, want the caller's own deadline to be the reason", err)
	}
	if elapsed > 2*time.Second {
		t.Errorf("returned after %v; the caller's deadline was not honoured", elapsed)
	}
}
