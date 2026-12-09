package resolvers

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/clock"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/coalesce"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/trust"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/urlref"
)

// WellKnownKeyResolver fetches a JWKS-shaped document from one fixed,
// operator-chosen URL and caches resolved keys with a TTL. The document is a
// plain RFC 7517 JWK Set, not a WellKnownManifest — a manifest carries no keys
// member, and a JWK Set carries no manifest version, so the endpoint face's
// version gate does not apply here. The wire form is the RFC 7517 subset:
//
//	{"keys":[{"kid":"agent1.v1","kty":"OKP","crv":"Ed25519","x":"<base64url>"}]}
//
// NOTE: kid-matched keys in fora.json are the pre-WBA-split identity shape.
// For party IDENTITY keys use WBAKeyResolver, which resolves the WBA directory
// (WBADirectoryPath) by RFC 7638 thumbprint with validity windows and
// revocation; this resolver remains for fixed-URL JWKS documents.
type WellKnownKeyResolver struct {
	url      string
	http     *http.Client
	ttl      time.Duration
	now      func() time.Time
	allow    func(keyID string) bool
	mu       sync.RWMutex
	cache    map[string]ed25519.PublicKey
	cacheExp time.Time
	// refreshes shares one JWK Set read among the callers whose cache misses at once
	// (refresh).
	refreshes coalesce.Group[struct{}]
}

// WellKnownOptions tune the resolver. Zero values are safe defaults.
type WellKnownOptions struct {
	// HTTP overrides the client used to fetch. The nil-default differs by resolver
	// because the URL's provenance differs: WellKnownKeyResolver fetches a
	// fixed, operator-chosen JWKS URL, so it dials that URL's host and port with no
	// address guard, over https alone, and dials a redirect to any other host or
	// port through the SSRF guard; WellKnownEndpointResolver and WellKnownRequirementsReader fetch a
	// REQUEST-DERIVED or caller-named host, so they default to the SSRF-guarded
	// client NewGuardedClient builds (same threat shape as the WBA directory
	// fetch). No default client takes a proxy from the environment, and every default
	// gives up after ten seconds. WellKnownKeyResolver's JWK Set read follows at most
	// five redirects; the endpoint resolver and the requirements reader read
	// /.well-known/fora.json with no redirect, and refuse any 3xx as
	// ErrRedirectRefused. On a client the caller supplies, the address check and TLS
	// trust are the caller's (AGENTS.md, "SDK code"); every read still requires https,
	// the JWK Set read still caps the redirects, and a fora.json read still follows
	// none.
	HTTP *http.Client
	// RootCAs, when non-nil, is the only set of roots the default client verifies the
	// server's certificate chain against, in place of the system pool. It applies to
	// the client a face builds; a client injected through HTTP is the caller's own
	// and keeps its trust.
	RootCAs *x509.CertPool
	// TTL is how long a successful fetch is cached (≤0 → 5 minutes).
	TTL time.Duration
	// Now overrides the clock for cache freshness (nil → time.Now). Tests inject.
	Now func() time.Time
	// Allow, when set, gates which keyids (WellKnownKeyResolver) or hosts
	// (WellKnownEndpointResolver) may resolve (nil → allow all known). It is the
	// trust-allowlist seam: an Exchange host the application does not trust can be
	// rejected here before any fetch.
	Allow func(id string) bool
}

// defaultWellKnownTTL is how long the two caching well-known resolvers reuse a fetched
// document when WellKnownOptions.TTL is unset.
const defaultWellKnownTTL = 5 * time.Minute

// NewWellKnownKeyResolver returns a resolver that lazily fetches the JWKS at url.
func NewWellKnownKeyResolver(url string, opts WellKnownOptions) *WellKnownKeyResolver {
	client := opts.HTTP
	if client == nil {
		client = configuredOriginClient(url, opts.RootCAs)
	}
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = defaultWellKnownTTL
	}
	now := clock.Or(opts.Now)
	return &WellKnownKeyResolver{
		url:   url,
		http:  client,
		ttl:   ttl,
		now:   now,
		allow: opts.Allow,
		cache: map[string]ed25519.PublicKey{},
	}
}

// configuredOriginClient is the key resolver's default client: the operator chose
// rawURL's address, so its host and port are dialled with no address guard, and a
// redirect to another host or port, which the server chose, is dialled through the
// guard. A URL that does not parse names no origin, so every dial is guarded.
func configuredOriginClient(rawURL string, roots *x509.CertPool) *http.Client {
	origin := ""
	if u, err := url.Parse(rawURL); err == nil {
		origin = authorityOf(u)
	}
	return redirectingClient(originTransport{
		origin:  origin,
		plain:   trust.Leg(nil, roots, nil),
		guarded: NewGuardedTransportWithRootCAs(nil, roots),
	})
}

// originTransport sends a request to the configured origin over the plain transport
// and every other request over the guarded one.
type originTransport struct {
	origin         string
	plain, guarded http.RoundTripper
}

func (t originTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if authorityOf(req.URL) == t.origin {
		return t.plain.RoundTrip(req)
	}
	return t.guarded.RoundTrip(req)
}

// authorityOf is u's host and port as a dial reads them: lower case, with https's
// port written out when u names none.
func authorityOf(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = urlref.HTTPSPort
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// Resolve implements helpers.KeyResolver. A cache hit short-circuits; a miss or
// TTL expiry triggers a single coalesced JWKS refresh.
func (r *WellKnownKeyResolver) Resolve(ctx context.Context, keyID string) (ed25519.PublicKey, error) {
	if r.allow != nil && !r.allow(keyID) {
		return nil, fmt.Errorf("%w: keyid %q not allowed", helpers.ErrUnknownKey, keyID)
	}
	if pub, ok := r.cachedKey(keyID); ok {
		return pub, nil
	}
	if err := r.refresh(ctx); err != nil {
		return nil, err
	}
	if pub, ok := r.cachedKey(keyID); ok {
		return pub, nil
	}
	return nil, fmt.Errorf("%w: keyid=%q", helpers.ErrUnknownKey, keyID)
}

func (r *WellKnownKeyResolver) cachedKey(keyID string) (ed25519.PublicKey, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.now().After(r.cacheExp) {
		return nil, false
	}
	pub, ok := r.cache[keyID]
	return pub, ok
}

// refresh reads the JWK Set again and caches its keys. A burst of callers whose cache
// missed at once shares ONE read (coalesce.Group): the read does not end with the
// context of the caller that started it, so one caller giving up fails no other, it is
// bounded by maxDocumentFetch whatever client was supplied, and each caller stops
// waiting when its own context ends.
func (r *WellKnownKeyResolver) refresh(ctx context.Context) error {
	_, err := r.refreshes.Do(ctx, r.url, maxDocumentFetch, func(ctx context.Context) (struct{}, error) {
		return struct{}{}, r.fetchKeys(ctx)
	})
	if err != nil && ctx.Err() != nil {
		return fmt.Errorf("resolvers: well-known: %w", err)
	}
	return err
}

// fetchKeys is the body of the shared read. It checks the cache first: a caller that
// missed may arrive after another read filled it.
func (r *WellKnownKeyResolver) fetchKeys(ctx context.Context) error {
	r.mu.RLock()
	fresh := r.now().Before(r.cacheExp)
	r.mu.RUnlock()
	if fresh {
		return nil
	}
	set, err := fetchJWKS(ctx, r.http, r.url)
	if err != nil {
		return err
	}
	next := ed25519KeysFromJWKS(set)
	r.mu.Lock()
	r.cache = next
	r.cacheExp = r.now().Add(r.ttl)
	r.mu.Unlock()
	return nil
}

// fetchJWKS GETs url and decodes it as an RFC 7517 JWK Set: the key face's read, which
// may follow redirects within the document reads' rules (fetchDocument). Lenient by
// design: only `keys` is read, and no media type is checked. go-jose (the canonical
// JOSE library) parses each JWK, decoding the OKP/Ed25519 `x` member into an
// ed25519.PublicKey on JSONWebKey.Key, rather than the SDK writing the kty/crv match
// and the base64url `x` decode by hand.
func fetchJWKS(ctx context.Context, client *http.Client, url string) (jose.JSONWebKeySet, error) {
	f, err := fetchDocument(ctx, client, url)
	if err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("resolvers: well-known: %w", err)
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(f.body, &set); err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("resolvers: well-known decode: %w: %w", ErrDirectoryUnavailable, err)
	}
	return set, nil
}

// ed25519KeysFromJWKS extracts the Ed25519 (OKP/crv=Ed25519) public keys from a
// go-jose-parsed JWK Set, keyed by kid. go-jose decodes the JWK `x` member into
// an ed25519.PublicKey on the JSONWebKey.Key field when kty=OKP and
// crv=Ed25519; any other key type (or a missing kid) is skipped, preserving the
// resolver's accept-only-Ed25519-keyed-by-kid behavior.
func ed25519KeysFromJWKS(set jose.JSONWebKeySet) map[string]ed25519.PublicKey {
	out := make(map[string]ed25519.PublicKey, len(set.Keys))
	for i := range set.Keys {
		k := set.Keys[i]
		if k.KeyID == "" {
			continue
		}
		pub, ok := k.Key.(ed25519.PublicKey)
		if !ok || len(pub) != ed25519.PublicKeySize {
			continue
		}
		out[k.KeyID] = pub
	}
	return out
}
