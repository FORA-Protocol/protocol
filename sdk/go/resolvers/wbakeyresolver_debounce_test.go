package resolvers_test

// wbakeyresolver_debounce_test.go — anti-amplification: the
// unknown-thumbprint force-refresh is throttled to one directory fetch per
// SyncDebounce window per host. Because the resolver runs BEFORE the ed25519
// check and the fetch host is the caller-supplied Signature-Agent, an
// unauthenticated caller must not be able to drive N outbound GETs with N
// unknown-thumbprint requests. A concurrent burst sharing one fetch is one of the
// shared-read scenarios (shared_read_faces_test.go).
//
// Parity contract (go/ts/python): a fetch-COUNTING origin + an INJECTED clock
// assert the SAME rate/count bound — a burst of N unknown lookups yields a
// bounded (independent-of-N) fetch count; the window resumes after SyncDebounce.
// Reuses newSigningKey, mustThumbprint and wbaAnchor from wba_keys_test.go, and
// marshalWBA from wba_origin_test.go (same package); the origin is a stack.Origin,
// which counts its directory fetches.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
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
