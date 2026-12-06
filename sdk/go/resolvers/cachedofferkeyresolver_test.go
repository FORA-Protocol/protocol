package resolvers_test

// cachedofferkeyresolver_test.go — behavior suite for CachedOfferKeyResolver, the
// domain-keyed offer-signing-key cache that consolidates the Broker's offer-key
// resolver and an agent-side MCP adapter's offer-key cache: per-domain TTL cache
// → WBA-directory read over https → revocation-aware active-key selection →
// not_after clamp. Each test reads a peer's own directory and revocation list under
// a fixed clock, through the trust parameter, as a caller does.

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// offerKeyResolver is a cache over roots, with the given TTL and a clock that reads
// *now; a zero ttl keeps the SDK's default.
func offerKeyResolver(roots *x509.CertPool, ttl time.Duration, now *time.Time) *resolvers.CachedOfferKeyResolver {
	return resolvers.NewCachedOfferKeyResolver(resolvers.CachedOfferKeyResolverConfig{
		RootCAs: roots,
		TTL:     ttl,
		Now:     func() time.Time { return *now },
	})
}

// exchangeServing is an origin serving a directory of jwks, with the revocation list
// the directory names when revoked is not nil.
func exchangeServing(t *testing.T, revoked []string, jwks ...*forav1.JsonWebKey) *wbaOrigin {
	t.Helper()
	origin := newWBAOrigin(t)
	if revoked == nil {
		origin.setWBA(marshalWBA(jwks...))
		return origin
	}
	revURL := origin.revocationURL()
	origin.setWBA(marshalProtoJSON(&forav1.WBAFile{Keys: jwks, RevocationUrl: &revURL}))
	origin.setRevocation(marshalRevocation(wbaAnchor, revoked...))
	return origin
}

func TestCachedOfferKeyResolver_CachesWithinTTL(t *testing.T) {
	t.Parallel()
	pub, jwk := activeWindowJWK("ex1")
	origin := exchangeServing(t, nil, jwk)
	now := wbaAnchor
	r := offerKeyResolver(origin.Trust, time.Minute, &now)
	got, err := r.Resolve(context.Background(), origin.Host)
	if err != nil {
		t.Fatalf("first Resolve: %v", err)
	}
	if !got.Equal(pub) {
		t.Fatal("resolved key must be the directory's active key")
	}
	// A second resolve within the TTL is a cache hit — no second fetch.
	if _, err := r.Resolve(context.Background(), origin.Host); err != nil {
		t.Fatalf("second Resolve: %v", err)
	}
	if origin.count() != 1 {
		t.Fatalf("expected one fetch within the TTL, got %d", origin.count())
	}
}

func TestCachedOfferKeyResolver_RefetchesAfterTTL(t *testing.T) {
	t.Parallel()
	_, jwk := activeWindowJWK("ex-ttl")
	origin := exchangeServing(t, nil, jwk)
	now := wbaAnchor
	r := offerKeyResolver(origin.Trust, time.Minute, &now)
	if _, err := r.Resolve(context.Background(), origin.Host); err != nil {
		t.Fatalf("first Resolve: %v", err)
	}
	// Advance past the TTL (still inside the key window): the entry is stale → refetch.
	now = wbaAnchor.Add(2 * time.Minute)
	if _, err := r.Resolve(context.Background(), origin.Host); err != nil {
		t.Fatalf("post-TTL Resolve: %v", err)
	}
	if origin.count() != 2 {
		t.Fatalf("expected a refetch after the TTL, got %d fetches", origin.count())
	}
}

// A TTL can only be shortened: one above the five-minute default means the default, so
// the revocation answer a key was selected under is never older than that.
func TestCachedOfferKeyResolver_ATTLAboveTheDefaultIsTheDefault(t *testing.T) {
	t.Parallel()
	_, jwk := activeWindowJWK("ex-ttl-cap")
	origin := exchangeServing(t, nil, jwk)
	now := wbaAnchor
	r := offerKeyResolver(origin.Trust, 1000*time.Hour, &now)
	if _, err := r.Resolve(context.Background(), origin.Host); err != nil {
		t.Fatalf("first Resolve: %v", err)
	}
	now = wbaAnchor.Add(4 * time.Minute)
	if _, err := r.Resolve(context.Background(), origin.Host); err != nil || origin.count() != 1 {
		t.Fatalf("inside five minutes: err %v, %d fetches; want a cache hit", err, origin.count())
	}
	now = wbaAnchor.Add(6 * time.Minute)
	if _, err := r.Resolve(context.Background(), origin.Host); err != nil || origin.count() != 2 {
		t.Fatalf("past five minutes: err %v, %d fetches; want a refetch", err, origin.count())
	}
}

func TestCachedOfferKeyResolver_ClampsExpiryToNotAfter(t *testing.T) {
	t.Parallel()
	// The TTL is longer than the key's remaining window, so the entry must expire at
	// not_after (anchor+1m), NOT at now+TTL — otherwise a key would keep verifying
	// up to a full TTL past its validity window.
	_, jwk := newSigningKey("ex-clamp", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Minute))
	origin := exchangeServing(t, nil, jwk)
	now := wbaAnchor
	r := offerKeyResolver(origin.Trust, 5*time.Minute, &now)
	if _, err := r.Resolve(context.Background(), origin.Host); err != nil {
		t.Fatalf("first Resolve: %v", err)
	}
	// Just before not_after: still a cache hit (no refetch).
	now = wbaAnchor.Add(time.Minute - time.Second)
	if _, err := r.Resolve(context.Background(), origin.Host); err != nil {
		t.Fatalf("pre-not_after Resolve: %v", err)
	}
	if origin.count() != 1 {
		t.Fatalf("entry must stay cached until not_after, got %d fetches", origin.count())
	}
	// At not_after the entry expires → refetch. The key is now also outside its
	// window, so selection fails closed — proving the clamp evicted at not_after
	// rather than at now+TTL.
	now = wbaAnchor.Add(time.Minute)
	_, err := r.Resolve(context.Background(), origin.Host)
	if !errors.Is(err, resolvers.ErrKeyExpired) {
		t.Fatalf("want ErrKeyExpired once the window closed, got %v", err)
	}
	if origin.count() != 2 {
		t.Fatalf("expected a refetch at not_after, got %d fetches", origin.count())
	}
}

func TestCachedOfferKeyResolver_SkipsRevokedKey(t *testing.T) {
	t.Parallel()
	// The first window-active key is on the exchange's own revocation list; the
	// resolver must serve the next active, non-revoked key — the cache is on a
	// verification path, so it MUST screen revocation (unlike the bare selector).
	pub1, k1 := activeWindowJWK("rev-a")
	pub2, k2 := activeWindowJWK("rev-b")
	origin := exchangeServing(t, []string{mustThumbprint(t, pub1)}, k1, k2)
	now := wbaAnchor
	r := offerKeyResolver(origin.Trust, 0, &now)
	got, err := r.Resolve(context.Background(), origin.Host)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if got.Equal(pub1) {
		t.Fatal("a revoked active key must never be served")
	}
	if !got.Equal(pub2) {
		t.Fatal("the next active, non-revoked key must be selected")
	}
}

// The exchange's list names its own keys only: another exchange's list that names this
// key revokes nothing here.
func TestCachedOfferKeyResolver_AnotherExchangesListRevokesNothing(t *testing.T) {
	t.Parallel()
	pub, jwk := activeWindowJWK("rev-scope")
	other := exchangeServing(t, []string{mustThumbprint(t, pub)})
	origin := newWBAOrigin(t, harness.Named("exchange"))
	revURL := other.revocationURL()
	origin.setWBA(marshalProtoJSON(&forav1.WBAFile{Keys: []*forav1.JsonWebKey{jwk}, RevocationUrl: &revURL}))
	now := wbaAnchor
	got, err := offerKeyResolver(origin.Trust, 0, &now).Resolve(context.Background(), origin.Host)
	if err != nil || !got.Equal(pub) {
		t.Fatalf("a list on another host must revoke nothing: key %x, err %v", got, err)
	}
}

// An anchored revocation_url whose list cannot be read leaves revocation unevaluated, and
// the resolver fails closed with the revocation_unevaluated token. A directory that
// declares none, and one whose revocation_url names another host, have no channel to
// evaluate.
func TestCachedOfferKeyResolver_AnUnreadableAnchoredListFailsClosed(t *testing.T) {
	t.Parallel()
	pub, jwk := activeWindowJWK("rev-unreadable")
	origin := exchangeServing(t, []string{}, jwk)
	origin.revDoc.Store(nil) // the list answers 404
	now := wbaAnchor
	_, err := offerKeyResolver(origin.Trust, 0, &now).Resolve(context.Background(), origin.Host)
	if !errors.Is(err, resolvers.ErrRevocationUnevaluated) {
		t.Fatalf("err = %v, want ErrRevocationUnevaluated", err)
	}
	if got := helpers.RefusalReason(err); got != "revocation_unevaluated" {
		t.Fatalf("refusal token = %q, want revocation_unevaluated", got)
	}
	// The list comes back: the next read evaluates it and serves the key.
	origin.setRevocation(marshalRevocation(wbaAnchor))
	later := wbaAnchor
	got, err := offerKeyResolver(origin.Trust, 0, &later).Resolve(context.Background(), origin.Host)
	if err != nil || !got.Equal(pub) {
		t.Fatalf("with the list readable: key %x, err %v; want the key", got, err)
	}
}

func TestCachedOfferKeyResolver_AnUnanchoredListIsNoChannel(t *testing.T) {
	t.Parallel()
	pub, jwk := activeWindowJWK("rev-unanchored")
	elsewhere := newWBAOrigin(t, harness.Named("exchange"))
	origin := newWBAOrigin(t)
	revURL := elsewhere.revocationURL() // unreadable: nothing is served there
	origin.setWBA(marshalProtoJSON(&forav1.WBAFile{Keys: []*forav1.JsonWebKey{jwk}, RevocationUrl: &revURL}))
	now := wbaAnchor
	got, err := offerKeyResolver(origin.Trust, 0, &now).Resolve(context.Background(), origin.Host)
	if err != nil || !got.Equal(pub) {
		t.Fatalf("an unanchored revocation_url names no channel: key %x, err %v", got, err)
	}
	if n := len(elsewhere.Requests()); n != 0 {
		t.Fatalf("the unanchored list was fetched %d times, want never", n)
	}
}

func TestCachedOfferKeyResolver_PropagatesFetchError(t *testing.T) {
	t.Parallel()
	origin := newWBAOrigin(t)
	origin.setWBAStatus(503)
	now := wbaAnchor
	_, err := offerKeyResolver(origin.Trust, 0, &now).Resolve(context.Background(), origin.Host)
	if !errors.Is(err, resolvers.ErrDirectoryUnavailable) || errors.Is(err, resolvers.ErrUnknownKey) {
		t.Fatalf("fetch error must propagate fail-closed as ErrDirectoryUnavailable, got %v", err)
	}
}

func TestCachedOfferKeyResolver_RejectsWhenNoActiveKey(t *testing.T) {
	t.Parallel()
	// An all-retired directory yields no active key: the resolver surfaces
	// ErrKeyExpired (fail-closed) rather than caching a nil key.
	origin := exchangeServing(t, nil, expiredWindowJWK("dead"))
	now := wbaAnchor
	if _, err := offerKeyResolver(origin.Trust, 0, &now).Resolve(context.Background(), origin.Host); !errors.Is(
		err, resolvers.ErrKeyExpired) {
		t.Fatalf("want ErrKeyExpired, got %v", err)
	}
}

// A domain is read over https from the origin it names and from nowhere else: a plaintext
// origin, one with a path, and a bare IPv6 literal are refused before anything is dialled.
func TestCachedOfferKeyResolver_RefusesAReferenceItWillNotFetch(t *testing.T) {
	t.Parallel()
	origin := newWBAOrigin(t)
	for name, domain := range map[string]string{
		"a plaintext origin": "http://" + origin.Host,
		"a path":             origin.Host + "/elsewhere",
		"a bare IPv6":        "::1",
	} {
		t.Run(name, func(t *testing.T) {
			now := wbaAnchor
			_, err := offerKeyResolver(origin.Trust, 0, &now).Resolve(context.Background(), domain)
			if !errors.Is(err, resolvers.ErrDirectoryUnavailable) {
				t.Fatalf("err = %v, want ErrDirectoryUnavailable", err)
			}
			if n := origin.Connections(); n != 0 {
				t.Fatalf("the reference was dialled (%d connections)", n)
			}
		})
	}
}

// compile-time assertion: CachedOfferKeyResolver implements helpers.KeyResolver
// (domain-keyed), so it drops into core.Verifier where the app resolvers do.
var _ interface {
	Resolve(context.Context, string) (ed25519.PublicKey, error)
} = (*resolvers.CachedOfferKeyResolver)(nil)
