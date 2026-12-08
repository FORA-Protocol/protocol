package resolvers

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/clock"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/lrucache"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/wbadir"
)

// defaultOfferKeyTTL bounds how long a fetched offer-signing key is served from the
// per-domain cache, and so how stale its revocation answer can be.
const defaultOfferKeyTTL = 5 * time.Minute

// maxCachedOfferKeys bounds the per-domain key cache. The key is a domain off
// Offer.exchange, so which entries appear is driven by incoming offers — an
// open-ended, caller-influenced key space, and an unbounded map over one is
// somewhere a caller can make the process grow without limit. An expiry is a
// FRESHNESS check rather than a removal, so a stale entry holds its slot until
// something reclaims it. A real deployment sees a handful of exchanges. Mirrors the
// bound the endpoint cache and the per-origin client pool already carry.
const maxCachedOfferKeys = 256

// CachedOfferKeyResolverConfig wires a CachedOfferKeyResolver. Its zero value is
// production-correct.
type CachedOfferKeyResolverConfig struct {
	// HTTP overrides the client used for the directory and revocation GETs. Nil
	// builds NewGuardedClientWithRootCAs(RootCAs): the exchange domain is
	// signature-covered but attacker-influenceable, so the guard costs nothing. A
	// client the caller supplies is used as given and is the caller's
	// responsibility (AGENTS.md, "SDK code"); every check of the documents runs all
	// the same: the directory is read over https with no redirect, and the revocation
	// list over https on every hop, with at most five redirects and none that carries
	// credentials.
	HTTP *http.Client
	// RootCAs, when non-nil, is the only set of roots the default client verifies a
	// certificate chain against, in place of the system pool.
	RootCAs *x509.CertPool
	// TTL tightens how long a key, and the revocation answer it was selected under,
	// is reused. 0, a negative value and a value above 5 minutes all mean 5 minutes.
	// The stored entry's expiry is clamped to min(now+TTL, key.not_after) so a key is
	// never served past its validity window.
	TTL time.Duration
	// Now is the clock for cache freshness, key selection and the directory's
	// response signatures; nil uses time.Now.
	Now func() time.Time
	// Logger receives best-effort revocation-refresh diagnostics (nil →
	// slog.Default()).
	Logger *slog.Logger
}

// CachedOfferKeyResolver resolves an exchange DOMAIN to that exchange's active
// Ed25519 offer-signing key, caching per domain with a TTL. It reads the domain's
// key directory itself — https, no redirect, the directory media type, and only the
// keys that signed the response — and screens them against that exchange's own
// revocation list, failing closed when an anchored list cannot be read. It is the
// SDK home of the per-domain-cache + active-key selection + not_after clamp. It
// implements helpers.KeyResolver keyed by domain (Offer.exchange), the same shape
// core.Verifier resolves offer keys through. An application with static keys
// implements that interface itself.
type CachedOfferKeyResolver struct {
	http *http.Client
	ttl  time.Duration
	now  func() time.Time
	book *revocationBook

	// cache evicts least-recently-used at a fixed cap and carries its own lock, so
	// this type holds no mutex. Concurrent misses for one domain still both fetch,
	// exactly as they did when the read and the write were separately locked.
	cache *lrucache.Cache[string, offerKeyEntry]
}

type offerKeyEntry struct {
	key ed25519.PublicKey
	exp time.Time
}

// NewCachedOfferKeyResolver builds a resolver with defaults applied.
func NewCachedOfferKeyResolver(cfg CachedOfferKeyResolverConfig) *CachedOfferKeyResolver {
	client := clientOr(cfg.HTTP, cfg.RootCAs)
	ttl := cfg.TTL
	if ttl <= 0 || ttl > defaultOfferKeyTTL {
		ttl = defaultOfferKeyTTL
	}
	now := clock.Or(cfg.Now)
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &CachedOfferKeyResolver{
		http:  client,
		ttl:   ttl,
		now:   now,
		book:  newRevocationBook(client, now, logger, maxCachedOfferKeys),
		cache: lrucache.New[string, offerKeyEntry](maxCachedOfferKeys),
	}
}

// Resolve implements helpers.KeyResolver: domain -> the exchange's active
// offer-signing key. A fresh cache entry short-circuits; a miss or TTL expiry reads
// the domain's WBA directory and revocation list, selects the first window-active,
// non-revoked key, and caches it with an expiry clamped to min(now+ttl, not_after).
// Any fetch or selection failure propagates so the Verifier rejects the offer
// fail-closed. A directory that cannot be read wraps ErrDirectoryUnavailable, and
// an anchored revocation list that was never read ErrRevocationUnevaluated. A
// domain that is not a host wraps ErrDirectoryUnavailable with malformed_url.
func (r *CachedOfferKeyResolver) Resolve(ctx context.Context, domain string) (ed25519.PublicKey, error) {
	now := r.now()
	if e, ok := r.cache.Get(domain); ok && now.Before(e.exp) {
		return e.key, nil
	}
	key, notAfter, err := r.read(ctx, domain, now)
	if err != nil {
		return nil, err
	}
	// Clamp so a key is never served past its validity window: with a plain now+ttl
	// the window is only re-checked on a cache miss, so a key could keep verifying up
	// to a full TTL beyond its not_after.
	r.cache.Put(domain, offerKeyEntry{key: key, exp: clampOfferKeyExpiry(now, r.ttl, notAfter)})
	return key, nil
}

// read selects domain's offer-signing key from its directory, screened by its list.
func (r *CachedOfferKeyResolver) read(
	ctx context.Context, domain string, now time.Time,
) (ed25519.PublicKey, time.Time, error) {
	base, host, err := directoryBase(domain)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("%w: %w", ErrDirectoryUnavailable, err)
	}
	dir, err := fetchWBAFile(ctx, r.http, wbadir.URL(base), now)
	if err != nil {
		return nil, time.Time{}, err
	}
	r.book.refresh(ctx, base, host, dir)
	if err := r.book.admit(base, host, dir); err != nil {
		return nil, time.Time{}, err
	}
	// The selector screens by thumbprint alone; host names whose list answers, so
	// no other party's list is consulted.
	return ActiveEd25519KeyWithExpiryScreened(dir, now, func(thumbprint string) bool {
		return r.book.isRevoked(host, thumbprint)
	})
}

// clampOfferKeyExpiry bounds a cache entry's expiry to the key's validity window:
// the entry expires at min(now+ttl, notAfter), so a key is never served past its
// not_after even within the TTL. Extracted as a pure helper so the tri-language
// clamp corpus (offer-key-clamp-vectors.json) replays the SAME arithmetic the
// resolver runs, rather than a re-inlined copy that could silently drift.
func clampOfferKeyExpiry(now time.Time, ttl time.Duration, notAfter time.Time) time.Time {
	exp := now.Add(ttl)
	if notAfter.Before(exp) {
		return notAfter
	}
	return exp
}
