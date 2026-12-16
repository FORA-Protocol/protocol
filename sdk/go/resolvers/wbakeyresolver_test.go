package resolvers_test

// wbakeyresolver_test.go — TDD red for WBAKeyResolver (sdk/go WBA directory
// resolution, revocation poller, ErrKeyRevoked/ErrKeyExpired,
// host-anchored revocation_url). All 14 tests drive through Resolve(ctx, keyID).
//
// The poll signals (pollSignals) are in wbakeyresolver_fixtures_test.go and the poll
// clock is harness.Clock; the origin and documents it serves are in wba_origin_test.go,
// and the signing keys in wba_keys_test.go.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// ── Test 1 ─────────────────────────────────────────────────────────────────

// TestWBAKeyResolver_Active verifies the happy path: the WBA directory is
// fetched, the key is identified by its RFC 7638 thumbprint, it is within its
// validity window, and Resolve returns the correct ed25519.PublicKey.
func TestWBAKeyResolver_Active(t *testing.T) {
	t.Parallel()
	fx := newWBAFixture(t, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))

	r := wbaResolver(fx.origin.Trust)
	got, err := r.Resolve(fx.ctx(), fx.tp)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if !got.Equal(fx.priv.Public()) {
		t.Fatal("resolved key mismatch")
	}
}

// ── Test 2 ─────────────────────────────────────────────────────────────────

// TestWBAKeyResolver_ErrKeyExpired verifies that a key outside its validity
// window returns ErrKeyExpired from Resolve.
func TestWBAKeyResolver_ErrKeyExpired(t *testing.T) {
	t.Parallel()
	fx := newWBAFixture(t, wbaAnchor.Add(-2*time.Hour), wbaAnchor.Add(-time.Hour))

	r := wbaResolver(fx.origin.Trust)
	_, err := r.Resolve(fx.ctx(), fx.tp)
	if !errors.Is(err, helpers.ErrKeyOutsideWindow) {
		t.Fatalf("want ErrKeyExpired, got %v", err)
	}
}

// ── Test 3 ─────────────────────────────────────────────────────────────────

// TestWBAKeyResolver_ErrUnknownKey verifies that a thumbprint absent from the
// directory returns ErrUnknownKey (the SDK sentinel name, not the app's
// ErrKeyUnknown).
func TestWBAKeyResolver_ErrUnknownKey(t *testing.T) {
	t.Parallel()
	_, jwk := newSigningKey("k1", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
	origin := stack.NewOrigin(t)
	origin.Directory(marshalWBA(jwk))

	ctx := helpers.WithSignatureAgent(context.Background(), origin.URL)
	r := wbaResolver(origin.Trust)
	_, err := r.Resolve(ctx, "absent-thumbprint")
	if !errors.Is(err, helpers.ErrUnknownKey) {
		t.Fatalf("want ErrUnknownKey, got %v", err)
	}
}

// ── Test 4 ─────────────────────────────────────────────────────────────────

// TestWBAKeyResolver_ErrKeyRevoked verifies that a thumbprint present in the
// revocation snapshot returns ErrKeyRevoked.
func TestWBAKeyResolver_ErrKeyRevoked(t *testing.T) {
	fx := newWBAFixture(t, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour), harness.OnPort443())
	fx.revoke(wbaAnchor, fx.tp)

	r := wbaResolver(fx.origin.Trust)
	_, err := r.Resolve(fx.ctx(), fx.tp)
	if !errors.Is(err, helpers.ErrKeyRevoked) {
		t.Fatalf("want ErrKeyRevoked, got %v", err)
	}
}

// ── Test 5 ─────────────────────────────────────────────────────────────────

// TestWBAKeyResolver_RotationSelfHeal verifies that when a key is added to the
// directory after the first cache prime, a single sync-refresh finds it.
func TestWBAKeyResolver_RotationSelfHeal(t *testing.T) {
	t.Parallel()
	_, k1 := newSigningKey("k1", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
	priv2, k2 := newSigningKey("k2", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
	tp2 := mustThumbprint(t, priv2.Public().(ed25519.PublicKey))

	origin := stack.NewOrigin(t)
	origin.Directory(marshalWBA(k1)) // prime: only k1

	now := wbaAnchor
	ctx := helpers.WithSignatureAgent(context.Background(), origin.URL)
	r := wbaResolverTTL(origin.Trust, time.Hour, func() time.Time { return now })

	// Prime the cache with k1-only (same seed ⇒ same key as k1 above).
	k1priv, _ := newSigningKey("k1", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
	tp1 := mustThumbprint(t, k1priv.Public().(ed25519.PublicKey))
	if _, err := r.Resolve(ctx, tp1); err != nil {
		t.Fatalf("prime: %v", err)
	}

	// Rotate in k2; cache still holds k1-only, so the lookup must self-heal.
	origin.Directory(marshalWBA(k1, k2))
	got, err := r.Resolve(ctx, tp2)
	if err != nil {
		t.Fatalf("self-heal lookup of rotated-in k2: %v", err)
	}
	if !got.Equal(priv2.Public()) {
		t.Fatal("resolved key mismatch after self-heal")
	}
}

// ── Test 6 ─────────────────────────────────────────────────────────────────

// TestWBAKeyResolver_RevocationRollbackIgnored verifies that a revocation
// snapshot with a strictly older as_of than the one already held is ignored —
// the monotonic guard must not un-revoke a key.
func TestWBAKeyResolver_RevocationRollbackIgnored(t *testing.T) {
	fx := newWBAFixture(t, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(1000*time.Hour), harness.OnPort443())
	// Newer snapshot revokes the key.
	now := wbaAnchor
	r := fx.revokedResolver(t, &now)
	// Publish a rolled-back (older as_of) snapshot that does not revoke the key.
	fx.origin.Revocations(marshalRevocation(wbaAnchor.Add(-time.Hour)))
	// Expire the TTL so the directory is re-fetched and revocation is refreshed.
	now = wbaAnchor.Add(2 * time.Hour)
	if _, err := r.Resolve(fx.ctx(), fx.tp); !errors.Is(err, helpers.ErrKeyRevoked) {
		t.Fatalf("rollback list (older as_of) must not un-revoke; got %v", err)
	}
}

// ── Test 7 ─────────────────────────────────────────────────────────────────

// TestWBAKeyResolver_RevocationForwardProgressApplied verifies that a snapshot
// with a strictly newer as_of that does NOT include the thumbprint un-revokes
// the key — forward progress on the as_of must apply.
func TestWBAKeyResolver_RevocationForwardProgressApplied(t *testing.T) {
	fx := newWBAFixture(t, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(1000*time.Hour), harness.OnPort443())

	now := wbaAnchor
	r := fx.revokedResolver(t, &now)
	// Strictly-newer snapshot that drops the thumbprint legitimately un-revokes.
	fx.origin.Revocations(marshalRevocation(wbaAnchor.Add(time.Hour)))
	now = wbaAnchor.Add(2 * time.Hour) // expire TTL
	got, err := r.Resolve(fx.ctx(), fx.tp)
	if err != nil {
		t.Fatalf("newer empty snapshot should un-revoke; got %v", err)
	}
	if !got.Equal(fx.priv.Public()) {
		t.Fatal("resolved key mismatch after un-revocation")
	}
}

// ── Test 8 ─────────────────────────────────────────────────────────────────

// TestWBAKeyResolver_FirstPollFarFutureAsOfClamp verifies that a
// far-future as_of on the first revocation poll is clamped to now+skew so that
// a later, honest revocation snapshot still applies rather than being frozen
// out by the monotonic guard.
func TestWBAKeyResolver_FirstPollFarFutureAsOfClamp(t *testing.T) {
	fx := newWBAFixture(t, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(1000*time.Hour), harness.OnPort443())
	// First snapshot: far-future as_of, nothing revoked.
	fx.revoke(wbaAnchor.Add(10000 * time.Hour))

	now := wbaAnchor
	ctx := fx.ctx()
	r := wbaResolverTTL(fx.origin.Trust, time.Hour, func() time.Time { return now })
	// Prime: far-future as_of must be clamped, not stored at the far-future value.
	if _, err := r.Resolve(ctx, fx.tp); err != nil {
		t.Fatalf("prime: %v", err)
	}
	// Advance past TTL; publish a real revocation snapshot.
	now = wbaAnchor.Add(2 * time.Hour)
	fx.origin.Revocations(marshalRevocation(wbaAnchor.Add(2*time.Hour), fx.tp))
	if _, err := r.Resolve(ctx, fx.tp); !errors.Is(err, helpers.ErrKeyRevoked) {
		t.Fatalf("far-future first as_of must not freeze later revocations; got %v", err)
	}
}

// ── Test 9 ─────────────────────────────────────────────────────────────────

// TestWBAKeyResolver_RemovalIsNotRevocation verifies the invariant that a key
// dropped from the directory resolves to ErrUnknownKey (not ErrKeyRevoked),
// so a composite resolver falls through to its next delegate.
func TestWBAKeyResolver_RemovalIsNotRevocation(t *testing.T) {
	t.Parallel()
	priv1, k1 := newSigningKey("k1", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(1000*time.Hour))
	tp1 := mustThumbprint(t, priv1.Public().(ed25519.PublicKey))
	_, k2 := newSigningKey("k2", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(1000*time.Hour))
	origin := stack.NewOrigin(t)
	origin.Directory(marshalWBA(k1))

	now := wbaAnchor
	ctx := helpers.WithSignatureAgent(context.Background(), origin.URL)
	r := wbaResolverTTL(origin.Trust, time.Hour, func() time.Time { return now })
	if _, err := r.Resolve(ctx, tp1); err != nil {
		t.Fatalf("prime: %v", err)
	}
	// Remove k1; directory now carries only k2.
	origin.Directory(marshalWBA(k2))
	now = wbaAnchor.Add(2 * time.Hour) // expire TTL → re-fetch k1-less directory
	_, err := r.Resolve(ctx, tp1)
	if !errors.Is(err, helpers.ErrUnknownKey) {
		t.Fatalf("removed key must be ErrUnknownKey, got %v", err)
	}
	if errors.Is(err, helpers.ErrKeyRevoked) {
		t.Fatal("removal must not be reported as revocation")
	}
}

// ── Test 10 ────────────────────────────────────────────────────────────────

// TestWBAKeyResolver_RevocationURLOffOriginFailsDiscovery: profile 1.1 keeps a
// revocation list on its directory's origin. A revocation_url on another host makes
// the directory a discovery failure: Resolve refuses with ErrRevocationUnevaluated and
// its token, and the list on the other host is never read.
func TestWBAKeyResolver_RevocationURLOffOriginFailsDiscovery(t *testing.T) {
	fx := newWBAFixture(t, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour), harness.OnPort443())
	other := fx.revokeFromOtherHost(t)

	_, err := wbaResolver(fx.origin.Trust).Resolve(fx.ctx(), fx.tp)
	_ = stack.Refused(t, err, "revocation_unevaluated")
	if !errors.Is(err, resolvers.ErrRevocationUnevaluated) {
		t.Fatalf("err = %v, want ErrRevocationUnevaluated", err)
	}
	if len(fx.origin.Requests()) == 0 {
		t.Fatal("the directory was never read")
	}
	if n := len(other.Requests()); n != 0 {
		t.Fatalf("the list off the directory's origin was read %d times, want never", n)
	}
}

// TestWBAKeyResolver_AnAnchoredListThatCannotBeReadFailsClosed: a directory that
// declares a revocation_url on its own host whose list never lands (the host answers
// 503) leaves revocation UNEVALUATED, and Resolve fails closed with
// ErrRevocationUnevaluated and its refusal token, distinct from ErrKeyRevoked
// ("evaluated, revoked"). A failed first read is a discovery failure, so the resolver
// keeps nothing from it: once the list is readable, the same resolver's next lookup
// reads the directory and its list again, and serves the key.
func TestWBAKeyResolver_AnAnchoredListThatCannotBeReadFailsClosed(t *testing.T) {
	fx := newWBAFixture(t, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour), harness.OnPort443())
	fx.origin.Directory(marshalWBAWithRevocation(fx.jwk, fx.origin.RevocationURL()))
	fx.origin.Revocations(harness.Bytes(nil).WithStatus(http.StatusServiceUnavailable))
	r := wbaResolver(fx.origin.Trust)

	_, err := r.Resolve(fx.ctx(), fx.tp)
	if !errors.Is(err, resolvers.ErrRevocationUnevaluated) {
		t.Fatalf("an unread anchored list must fail closed with ErrRevocationUnevaluated; got %v", err)
	}
	if errors.Is(err, helpers.ErrKeyRevoked) {
		t.Fatal("unevaluated must be distinct from revoked")
	}
	if got := helpers.RefusalReason(err); got != "revocation_unevaluated" {
		t.Fatalf("refusal token = %q, want revocation_unevaluated", got)
	}

	if n := fx.origin.RevocationHits(); n != 1 {
		t.Fatalf("precondition: the list was asked for %d times, want 1", n)
	}
	fx.origin.Revocations(marshalRevocation(wbaAnchor))
	if _, err := r.Resolve(fx.ctx(), fx.tp); err != nil {
		t.Fatalf("with the list readable the same resolver serves the key: %v", err)
	}
	if n := fx.origin.DirectoryHits(); n != 2 {
		t.Fatalf("the directory was read %d times, want 2: nothing is kept from a failed first read", n)
	}
}

// ── Test 11 ────────────────────────────────────────────────────────────────

// TestWBAKeyResolver_Run_PollerAppliesRevocation verifies that the background
// poller (Run) picks up a newly-published revocation without a directory
// re-fetch. The test observes the poller through the timer source it takes and
// advances a harness.Clock, without sleeping.
func TestWBAKeyResolver_Run_PollerAppliesRevocation(t *testing.T) {
	priv, jwk := newSigningKey("k1", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(1000*time.Hour))
	tp := mustThumbprint(t, priv.Public().(ed25519.PublicKey))
	origin := stack.NewOrigin(t, harness.OnPort443())
	origin.Directory(marshalWBAWithRevocation(jwk, origin.RevocationURL()))
	origin.Revocations(marshalRevocation(wbaAnchor.Add(-time.Hour))) // nothing revoked yet

	const pollInterval = 10 * time.Second
	clk := harness.NewClock(t, wbaAnchor)
	poll := newPollSignals(clk)

	r := resolvers.NewWBAKeyResolver(resolvers.WBAKeyResolverOptions{
		RootCAs:      origin.Trust,
		TTL:          100 * time.Hour, // never expires during the test → isolate poller
		PollInterval: pollInterval,
		Now:          clk.Now,
		After:        poll.after,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)

	ctxDir := helpers.WithSignatureAgent(ctx, origin.URL)

	// Prime the directory and an empty revocation snapshot.
	if _, err := r.Resolve(ctxDir, tp); err != nil {
		t.Fatalf("prime: %v", err)
	}

	// Publish a newer snapshot revoking the key, then cross one poll boundary:
	// wait for the poller to arm its tick, advance past the interval, wait for it
	// to arm the next one — no sleeps, no wall-clock deadline.
	origin.Revocations(marshalRevocation(wbaAnchor, tp))
	poll.crossOne(2 * pollInterval)

	if _, err := r.Resolve(ctxDir, tp); !errors.Is(err, helpers.ErrKeyRevoked) {
		t.Fatalf("running poller did not apply the revocation; got %v", err)
	}
}

// ── Test 12 ────────────────────────────────────────────────────────────────

// TestWBAKeyResolver_NoSignatureAgent verifies that an empty Signature-Agent
// in ctx (no directory URL) returns ErrUnknownKey.
func TestWBAKeyResolver_NoSignatureAgent(t *testing.T) {
	t.Parallel()
	r := resolvers.NewWBAKeyResolver(resolvers.WBAKeyResolverOptions{
		Now: func() time.Time { return wbaAnchor },
	})
	// Context carries no Signature-Agent — SignatureAgentFromContext returns "".
	_, err := r.Resolve(context.Background(), "any-thumbprint")
	if !errors.Is(err, helpers.ErrUnknownKey) {
		t.Fatalf("want ErrUnknownKey for empty Signature-Agent, got %v", err)
	}
}

// ── Test 13 ────────────────────────────────────────────────────────────────

// TestWBAKeyResolver_TTLCacheHit verifies that within the cache TTL a failing
// origin does not prevent successful resolution (the cached directory is used).
func TestWBAKeyResolver_TTLCacheHit(t *testing.T) {
	t.Parallel()
	fx := newWBAFixture(t, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(10*time.Hour))

	now := wbaAnchor
	r := wbaResolverTTL(fx.origin.Trust, time.Hour, func() time.Time { return now })

	if _, err := r.Resolve(fx.ctx(), fx.tp); err != nil {
		t.Fatalf("first lookup: %v", err)
	}
	// Origin now fails; a cache hit must still succeed within TTL.
	fx.origin.Directory(harness.Bytes(nil).WithStatus(http.StatusInternalServerError))
	if _, err := r.Resolve(fx.ctx(), fx.tp); err != nil {
		t.Fatalf("cached lookup should not hit origin: %v", err)
	}
}

// ── Test 14 ────────────────────────────────────────────────────────────────

// TestWBAKeyResolver_FetchError verifies that a directory answering 500, or 404,
// returns an error wrapping ErrDirectoryUnavailable that is NOT
// errors.Is(ErrUnknownKey). A 404 also wraps ErrDocumentNotFound, so a caller can
// tell a directory that is not there from one that is down; a 500 does not.
//
// This distinction is load-bearing: the broker composite fails closed on any
// non-ErrUnknownKey error; if a well-known outage returned ErrUnknownKey the
// composite would fall through to the next delegate, silently enabling a
// possibly-revoked key.
func TestWBAKeyResolver_FetchError(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		status   int
		notFound bool
	}{
		{http.StatusInternalServerError, false},
		{http.StatusNotFound, true},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			t.Parallel()
			origin := stack.NewOrigin(t)
			origin.Directory(harness.Bytes(nil).WithStatus(tc.status))

			ctx := helpers.WithSignatureAgent(context.Background(), origin.URL)
			r := wbaResolver(origin.Trust)
			_, err := r.Resolve(ctx, "any-thumbprint")
			if err == nil {
				t.Fatalf("want error from a %d origin, got nil", tc.status)
			}
			if !errors.Is(err, resolvers.ErrDirectoryUnavailable) {
				t.Fatalf("want error wrapping ErrDirectoryUnavailable, got %v", err)
			}
			if errors.Is(err, resolvers.ErrDocumentNotFound) != tc.notFound {
				t.Fatalf("errors.Is(err, ErrDocumentNotFound) = %v for a %d, want %v: %v",
					!tc.notFound, tc.status, tc.notFound, err)
			}
			// CRITICAL: fetch failure MUST NOT be confused with an unknown key; the
			// composite resolver must halt (fail closed), not fall through.
			if errors.Is(err, helpers.ErrUnknownKey) {
				t.Fatal(
					"fetch/parse failure must be errors.Is-DISTINCT from ErrUnknownKey to preserve broker composite fail-closed " +
						"semantics",
				)
			}
		})
	}
}
