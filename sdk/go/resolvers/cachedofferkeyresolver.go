package resolvers

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/lrucache"
)

// defaultOfferKeyTTL bounds how long a fetched offer-signing key is served from the
// per-domain cache when no TTL is configured.
const defaultOfferKeyTTL = 5 * time.Minute

// maxCachedOfferKeys bounds the per-domain key cache. The key is a domain off
// Offer.exchange, so which entries appear is driven by incoming offers — an
// open-ended, caller-influenced key space, and an unbounded map over one is
// somewhere a caller can make the process grow without limit. An expiry is a
// FRESHNESS check rather than a removal, so a stale entry holds its slot until
// something reclaims it. A real deployment sees a handful of exchanges. Mirrors the
// bound the endpoint cache and the per-origin client pool already carry.
const maxCachedOfferKeys = 256

// OfferDirectoryFetcher fetches a domain's WBA identity directory. It is the
// injected IO seam of CachedOfferKeyResolver: the default (NewWBADirectoryFetcher)
// GETs https://domain/.well-known/http-message-signatures-directory through an
// SSRF-guarded client, but an application injects its own (wrapping its shared
// well-known fetch) and a test injects a directory table with no network.
type OfferDirectoryFetcher func(ctx context.Context, domain string) (*forav1.WBAFile, error)

// CachedOfferKeyResolverConfig wires a CachedOfferKeyResolver.
type CachedOfferKeyResolverConfig struct {
	// Fetch resolves a domain to its WBA directory. REQUIRED —
	// NewCachedOfferKeyResolver panics when it is nil.
	Fetch OfferDirectoryFetcher
	// TTL bounds the per-domain cache; <=0 uses defaultOfferKeyTTL. The stored
	// entry's expiry is clamped to min(now+TTL, key.not_after) so a key is never
	// served past its validity window.
	TTL time.Duration
	// Now is the cache-freshness + selection clock; nil uses time.Now. Tests inject.
	Now func() time.Time
	// Revoked screens a candidate offer-signing key by its RFC 7638 thumbprint and
	// the exchange domain whose directory it came from: a revoked key is skipped
	// during selection so the resolver never serves a window-active-but-revoked key
	// on the verification path. It must answer from that exchange's own revocation
	// list only — no party's list revokes another party's key. nil screens nothing;
	// leaving it nil is a visible waiver of emergency revocation.
	//
	// WBAKeyResolver.Revoked has this shape and injects directly. It knows the
	// list of a directory only once that resolver has fetched the directory, so a
	// predicate built on it screens only exchanges whose directories it has
	// resolved.
	Revoked func(thumbprint, exchange string) bool
}

// CachedOfferKeyResolver resolves an exchange DOMAIN to that exchange's active
// Ed25519 offer-signing key, caching per domain with a TTL and folding revocation
// screening into selection. It is the SDK home of the per-domain-cache + active-key
// selection + not_after clamp that the Broker (offerkeys.Resolver) and the MCP shim
// (ExchangeOfferKeyCache) each re-implemented — so the clamp, the off-by-one-prone
// min(now+ttl, not_after), lives and is fixed once. It implements helpers.KeyResolver
// keyed by domain (Offer.exchange), the same shape core.Verifier resolves offer keys
// through, so a Broker or MCP client Verifier can inject the SAME cache.
type CachedOfferKeyResolver struct {
	fetch   OfferDirectoryFetcher
	ttl     time.Duration
	now     func() time.Time
	revoked func(thumbprint, exchange string) bool

	// cache evicts least-recently-used at a fixed cap and carries its own lock, so
	// this type holds no mutex. Concurrent misses for one domain still both fetch,
	// exactly as they did when the read and the write were separately locked.
	cache *lrucache.Cache[string, offerKeyEntry]
}

type offerKeyEntry struct {
	key ed25519.PublicKey
	exp time.Time
}

// NewCachedOfferKeyResolver builds a resolver with defaults applied. It panics when
// cfg.Fetch is nil: a resolver with no directory source can never resolve anything,
// so the misconfiguration is caught at construction, not on the first Resolve.
func NewCachedOfferKeyResolver(cfg CachedOfferKeyResolverConfig) *CachedOfferKeyResolver {
	if cfg.Fetch == nil {
		panic("resolvers: CachedOfferKeyResolver requires a Fetch directory fetcher")
	}
	ttl := cfg.TTL
	if ttl <= 0 {
		ttl = defaultOfferKeyTTL
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &CachedOfferKeyResolver{
		fetch:   cfg.Fetch,
		ttl:     ttl,
		now:     now,
		revoked: cfg.Revoked,
		cache:   lrucache.New[string, offerKeyEntry](maxCachedOfferKeys),
	}
}

// Resolve implements helpers.KeyResolver: domain -> the exchange's active
// offer-signing key. A fresh cache entry short-circuits; a miss or TTL expiry
// fetches the domain's WBA directory, selects the first window-active, non-revoked
// key (ActiveEd25519KeyWithExpiryScreened), and caches it with an expiry clamped to
// min(now+ttl, not_after). Any fetch or selection failure propagates so the Verifier
// rejects the offer fail-closed.
func (r *CachedOfferKeyResolver) Resolve(ctx context.Context, domain string) (ed25519.PublicKey, error) {
	now := r.now()
	if e, ok := r.cache.Get(domain); ok && now.Before(e.exp) {
		return e.key, nil
	}

	dir, err := r.fetch(ctx, domain)
	if err != nil {
		return nil, err
	}
	var screen func(thumbprint string) bool
	if r.revoked != nil {
		// The selector screens by thumbprint alone; the domain names whose list
		// answers, so the predicate never consults another party's list.
		screen = func(thumbprint string) bool { return r.revoked(thumbprint, domain) }
	}
	key, notAfter, err := ActiveEd25519KeyWithExpiryScreened(dir, now, screen)
	if err != nil {
		return nil, err
	}
	// Clamp so a key is never served past its validity window: with a plain now+ttl
	// the window is only re-checked on a cache miss, so a key could keep verifying up
	// to a full TTL beyond its not_after.
	exp := clampOfferKeyExpiry(now, r.ttl, notAfter)
	r.cache.Put(domain, offerKeyEntry{key: key, exp: exp})
	return key, nil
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

// NewWBADirectoryFetcher returns the default OfferDirectoryFetcher: it GETs
// https://domain/.well-known/http-message-signatures-directory through client,
// with no redirect, checks its media type and response signatures, and
// protojson-decodes the WBAFile, keeping only the keys that signed the response.
// client nil installs NewGuardedClientWithRootCAs with the RootCAs option, the
// same SSRF-guarded default WBAKeyResolver uses — the exchange domain is
// signature-covered but attacker-influenceable, so the guard costs nothing. The
// domain is used as the offer names it, an optional port included. A caller that must reach a private or
// plaintext directory injects a client that decides where the https URL is dialed.
//
// scheme and port are deprecated: scheme accepts only "" and "https", in any letter
// case, and port only "" and "443". Any other value makes every fetch fail with
// ErrDirectoryUnavailable before anything is dialed, wrapping a refusal whose token
// (helpers.ReasonOf) is scheme_refused or port_refused. Both are removed in 2.0; pass
// "" for each.
//
// Any failure wraps ErrDirectoryUnavailable. A 404 also wraps ErrDocumentNotFound,
// a redirect ErrRedirectRefused, the wrong media type ErrMediaTypeRefused, and a
// response whose signatures cannot be checked helpers.ErrDirectoryResponseUnsigned
// (with helpers.ErrDigestMismatch when its Content-Digest does not match). A body
// that does not decode is ErrDirectoryUnavailable alone. A response no listed key
// signed returns a file listing no key, and no error.
//
// opts is variadic so the common call omits it; at most ONE options value is honored
// (the first). Its Now is the clock the response signatures are judged at, and its
// RootCAs the roots the default client trusts.
func NewWBADirectoryFetcher(
	client *http.Client,
	scheme, port string,
	opts ...WBADirectoryFetcherOptions,
) OfferDirectoryFetcher {
	var o WBADirectoryFetcherOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	if client == nil {
		client = guardedClient(o.RootCAs)
	}
	refused := refuseDirectoryOptions(scheme, port)
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	return func(ctx context.Context, domain string) (*forav1.WBAFile, error) {
		if refused != nil {
			return nil, refused
		}
		return fetchWBAFile(ctx, client, "https://"+joinDirectoryHost(domain, port), now())
	}
}

// refuseDirectoryOptions is the refusal of NewWBADirectoryFetcher's deprecated scheme
// and port arguments: a scheme other than https (the token scheme_refused), or a port
// other than https's default (port_refused). The domain an offer names carries its
// own port when it needs one.
func refuseDirectoryOptions(scheme, port string) error {
	if err := refuseSchemeOption(scheme); err != nil {
		return fmt.Errorf("resolvers: WBA directory: %w: %w", ErrDirectoryUnavailable, err)
	}
	if port != "" && port != "443" {
		return fmt.Errorf("resolvers: WBA directory: %w: %w", ErrDirectoryUnavailable, &helpers.RefusalError{
			Reason: reasonPortRefused,
			Err:    fmt.Errorf("refusing the port argument %q; the domain carries its own port", port),
		})
	}
	return nil
}

// WBADirectoryFetcherOptions tunes NewWBADirectoryFetcher; omitting it is its zero
// value.
type WBADirectoryFetcherOptions struct {
	// Now is the clock a directory's response signatures are judged against, read on
	// every fetch; nil uses time.Now. Pass the clock CachedOfferKeyResolverConfig.Now
	// selects keys with, so the two agree. Tests inject.
	Now func() time.Time
	// RootCAs, when non-nil, is the only set of roots the default client verifies a
	// directory's certificate chain against, in place of the system pool. It applies
	// only when the fetcher builds its client (client nil); an injected client is the
	// caller's own and keeps its trust.
	RootCAs *x509.CertPool
}

// joinDirectoryHost joins an exchange domain and a configured port into the
// authority the directory URL is built on. It is the ORACLE for the fetcher-level
// port join: sdk/python and sdk/ts replay wba-join-vectors.json (emitted by running
// this function) and must reproduce it for every vector, so the three SDKs cannot
// answer a different URL for the same exchange.
//
// An empty port leaves the domain alone so the scheme default applies. Otherwise
// net.JoinHostPort does the join, which brackets ANY host containing a colon. That
// covers two shapes: a host that already carries brackets, giving [[::1]]:8443, and
// a host that already carries a port, giving [exchange.example:8443]:9000.
//
// The first cannot arrive through a validated offer. Offer.exchange
// (proto/fora/v1/fora.proto) is constrained to a bare domain with an OPTIONAL
// NUMERIC PORT, so no bracket and no bare IPv6 literal passes. The second is
// reachable in production, because that optional port is exactly what admits
// "exchange.example:8443" — the spelling the field's own doc comment uses as its
// example. An Exchange whose offers name a port, read by a fetcher configured with a
// port of its own, joins to an authority no transport accepts. The directory is then
// never fetched and every offer from that Exchange fails to verify, silently, down
// the fail-closed path.
//
// The vectors pin all of it, dialability included: three SDKs agreeing on an
// unreachable URL is a property worth having, and three SDKs quietly disagreeing is
// not.
func joinDirectoryHost(domain, port string) string {
	if port == "" {
		return domain
	}
	return net.JoinHostPort(domain, port)
}
