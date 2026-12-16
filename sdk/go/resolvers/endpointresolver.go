package resolvers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/clock"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/coalesce"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/endpointrule"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/lrucache"
)

// maxWellKnownDocBytes bounds the well-known / JWKS response body read. A hostile
// or misconfigured origin cannot force an unbounded read into the JSON decoder;
// well-known documents are small. Mirrors the WBA fetch's maxDocBytes cap and the
// Python / TS 1 MiB well-known bound so the three SDKs agree on the ceiling.
const maxWellKnownDocBytes = 1 << 20 // 1 MiB

// ErrNoEndpoint signals that an Exchange's /.well-known/fora.json was fetched and
// decoded successfully but advertises no endpoint (WellKnownManifest.endpoint,
// proto field 12, absent). It is deliberately distinct from a transport or
// decode failure: the manifest exists, the Exchange simply has not closed the
// "defined-but-inert endpoint" gap. Callers can tell "Exchange unreachable" from
// "Exchange reachable but not self-advertising an endpoint".
//
// WellKnownEndpointResolver also returns it for the refusal this deployment's own
// configuration decides before anything is dialled: a host the Allow overlay
// rejects. It is final, so the client tier reports it as not sent rather than
// retrying it.
var ErrNoEndpoint = errors.New("resolvers: well-known manifest has no endpoint")

// ErrEndpointRefused signals that a manifest WAS read and advertises an endpoint
// this resolver will not hand back: one on a host unrelated to the domain that
// served the manifest, or one carrying userinfo.
//
// Distinct from ErrNoEndpoint and from a transport failure because it is a
// VERDICT — the Exchange answered, and the answer is not usable. A caller that
// classifies retryability reads this as final rather than as something to try
// again in a moment.
var ErrEndpointRefused error = &helpers.RefusalError{
	Reason: "endpoint_refused",
	Err:    errors.New("resolvers: well-known manifest advertises an unusable endpoint"),
}

// ErrManifestVersionRefused re-exports helpers.ErrManifestVersionRefused — the
// verdict CheckWellKnownManifestVersion returns for a /.well-known/fora.json
// whose WellKnownManifest.ver this reader does not accept — so the endpoint
// resolver's refusal is checkable from this package beside ErrNoEndpoint and
// ErrEndpointRefused without a caller importing helpers directly. One sentinel
// under two names: an injected resolver that wraps either is classified the
// same way by the client tier.
//
// Like ErrEndpointRefused it is a VERDICT — final, not a transport failure to
// retry — and it is never cached. The rule, and why the gate runs before any
// other member is read, are stated once on WellKnownManifest.ver in the proto.
var ErrManifestVersionRefused = helpers.ErrManifestVersionRefused

// manifestVer is the string the version rule reads out of the raw `ver` member.
// A member that is absent, null, or not a JSON string yields "" — the value an
// absent field arrives as — so the rule refuses it as absent. Python and TS make
// the same choice (any non-string is absent), so the three languages return the
// same verdict for the same document.
func manifestVer(raw json.RawMessage) string {
	var s string
	if len(raw) == 0 || json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

// accountRegistration is the manifest block describing how to open an account.
// Only data_schema is read; any member the block gains later is ignored here, which
// is the robustness rule this document is read under.
type accountRegistration struct {
	// DataSchema is kept as raw bytes because every cap the registration-schema
	// rules state is defined over the bytes AS SERVED. Decoding and re-encoding
	// would change the length the size cap measures and the number formatting the
	// canonical form pins.
	DataSchema json.RawMessage `json:"data_schema"`
}

// maxCachedEndpoints bounds the per-host endpoint cache. The key is an
// Offer.exchange host, so which entries appear is driven by incoming offers — an
// open-ended, caller-influenced key space, and an unbounded map over one is
// somewhere an authenticated caller can make the process grow without limit. A
// real deployment reports to a handful of Exchanges. Mirrors the bound the
// per-origin client pool above this resolver already carries.
const maxCachedEndpoints = 256

// maxManifestFetch bounds the SHARED manifest fetch — the one every coalesced
// waiter is served from, which therefore cannot take any single caller's deadline.
//
// It exists because the alternative is no bound at all: WellKnownOptions.HTTP
// accepts any *http.Client, the constructor doc invites one, and http.DefaultClient
// has no timeout. A manifest is a small document from a host an offer named; a
// fetch still running after this is not going to succeed.
const maxManifestFetch = 30 * time.Second

// WellKnownEndpointResolver resolves an Exchange domain to its self-advertised
// ExchangeService endpoint by fetching https://{host}/.well-known/fora.json and
// reading WellKnownManifest.endpoint. Unlike WellKnownKeyResolver (one fixed
// URL), it is HOST-KEYED: a Broker resolves an arbitrary, signature-covered
// Offer.exchange host per request, so the cache, TTL freshness, and single-flight
// coalescing are all per host. The pre-seeded registry is a TRUST overlay (the
// Allow hook), never the source of the endpoint — that is the Offer.exchange
// routing invariant: the endpoint always comes from the exchange's own manifest.
//
// Because that host space is caller-influenced, neither per-host structure may
// grow without limit. The cache evicts least-recently-used at a fixed cap;
// coalescing is a coalesce.Group, which drops a host's entry as soon as its
// fetch completes and so holds nothing between calls.
type WellKnownEndpointResolver struct {
	http  *http.Client
	ttl   time.Duration
	now   func() time.Time
	allow func(host string) bool
	sf    coalesce.Group[string]
	cache *lrucache.Cache[string, endpointEntry]
}

type endpointEntry struct {
	endpoint string
	exp      time.Time
}

// NewWellKnownEndpointResolver returns a host-keyed resolver. Zero-value options
// are safe defaults (5-minute TTL, real clock, SSRF-GUARDED client). The manifest is
// always read over https.
//
// The endpoint host is REQUEST-DERIVED: a Broker resolves a per-request,
// signature-covered Offer.exchange host and this resolver fetches that host's
// /.well-known/fora.json. That is the same threat shape as the WBA directory
// fetch — a caller-influenced host reached over the network — so the default
// client is SSRF-guarded (NewGuardedClient, with opts.RootCAs as its roots when
// set), NOT an unguarded one. (The fixed-URL WellKnownKeyResolver keeps a default
// with no address guard: its URL is an operator-chosen constant, not
// request-derived.)
// A client supplied through opts.HTTP is used as given and is the caller's
// responsibility; the manifest read still requires https and follows no redirect.
func NewWellKnownEndpointResolver(opts WellKnownOptions) *WellKnownEndpointResolver {
	client := clientOr(opts.HTTP, opts.RootCAs)
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = defaultWellKnownTTL
	}
	now := clock.Or(opts.Now)
	return &WellKnownEndpointResolver{
		http:  client,
		ttl:   ttl,
		now:   now,
		allow: opts.Allow,
		cache: lrucache.New[string, endpointEntry](maxCachedEndpoints),
	}
}

// admit refuses, before any fetch, a host that ParseHost refuses and a host the Allow
// overlay rejects, and returns the parsed host the manifest is read from.
func (r *WellKnownEndpointResolver) admit(host string) (helpers.Host, error) {
	parsed, err := helpers.ParseHost(host)
	if err != nil {
		return helpers.Host{}, fmt.Errorf("resolvers: resolve endpoint: %w", err)
	}
	if r.allow != nil && !r.allow(host) {
		return helpers.Host{}, fmt.Errorf("%w: host %q not allowed", ErrNoEndpoint, host)
	}
	return parsed, nil
}

// ResolveEndpoint returns the ExchangeService endpoint host advertises in its
// well-known manifest. A fresh cache entry short-circuits; a miss or TTL expiry
// triggers a single coalesced per-host fetch. A host the Allow overlay rejects
// never reaches the network.
//
// host must be a bare host as helpers.ParseHost reads one — no scheme, path, query or
// userinfo, though a port is fine. That is checked here rather than assumed, for the same reason
// vetAdvertisedEndpoint runs here: it is a property of building this URL, not of
// any one caller's plans for it.
func (r *WellKnownEndpointResolver) ResolveEndpoint(ctx context.Context, host string) (string, error) {
	// Checked BEFORE the Allow overlay and before the cache. The manifest is read from
	// the parsed host's origin, so a path or a query in the value can never choose
	// WHAT gets fetched, and the raw string is the cache key, so admitting one would
	// also put it in a shared map.
	parsed, err := r.admit(host)
	if err != nil {
		return "", err
	}
	if ep, ok := r.cached(host); ok {
		return ep, nil
	}
	// A concurrent burst for one host issues ONE fetch and shares its result
	// (coalesce.Group): the fetch outlives the caller that started it and carries
	// maxManifestFetch, because WellKnownOptions.HTTP admits a client with no timeout
	// at all, and each caller stops waiting when its own context ends. The group
	// holds a key only while its call is in flight, so coalescing state cannot
	// accumulate over the caller-influenced host space.
	ep, err := r.sf.Do(ctx, host, maxManifestFetch, func(fetchCtx context.Context) (string, error) {
		return r.fetchEndpoint(fetchCtx, host, parsed)
	})
	if err != nil && ctx.Err() != nil {
		return "", fmt.Errorf("resolvers: resolve endpoint for %q: %w", host, err)
	}
	if err != nil {
		return "", err
	}
	return ep, nil
}

// fetchEndpoint reads host's endpoint out of the manifest of parsed, the host ParseHost
// read from it, and caches it under host. It is the body of
// the shared fetch, so it re-checks the cache first: another goroutine may have fetched
// while this one waited.
func (r *WellKnownEndpointResolver) fetchEndpoint(ctx context.Context, host string, parsed helpers.Host) (
	string, error,
) {
	if ep, ok := r.cached(host); ok {
		return ep, nil // another goroutine fetched while we waited
	}
	// The document version gate runs before the endpoint is so much as looked at
	// (readManifestMembers), and only on the manifest faces: the key face reads a
	// JWKS document that carries no manifest version. An endpoint member that is not a
	// string is absent, as decodeMembers reads every member.
	members, ferr := readManifestMembers(ctx, r.http, parsed)
	if ferr != nil {
		return "", ferr
	}
	endpoint := decodeMembers(members, &forav1.WellKnownManifest{}).GetEndpoint()
	if endpoint == "" {
		return "", fmt.Errorf("%w: host=%q", ErrNoEndpoint, host)
	}
	if verr := vetAdvertisedEndpoint(host, endpoint); verr != nil {
		return "", verr
	}
	r.store(host, endpoint)
	return endpoint, nil
}

// vetAdvertisedEndpoint decides whether an endpoint a manifest advertises may be
// handed back at all. It runs HERE, in the resolver, rather than in each caller.
//
// The manifest that named this endpoint is served by the very host the call is
// bound for, so the endpoint is only as trustworthy as that host. An Exchange may
// advertise itself or a subdomain of itself, and nothing else — an endpoint on an
// unrelated host is one this resolver refuses to return, whatever the caller
// intends to do with it. A dial-time address guard has no objection to an
// unrelated PUBLIC host, so nothing below this catches it.
//
// It sits in the resolver because every consumer needs it and none of them can be
// relied on to remember: the check is a property of reading an endpoint out of a
// manifest, not of any one caller's plans for it. A caller may of course check
// again.
//
// Userinfo is refused for a different reason with the same shape. The host
// comparison reads the authority's host and ignores any user:password before it,
// so an endpoint carrying credentials would pass the host check and then have
// net/http stamp an Authorization header the SDK never chose, on a leg that
// already carries the agent's own signature.
func vetAdvertisedEndpoint(host, endpoint string) error {
	if err := endpointrule.Vet(host, endpoint); err != nil {
		return fmt.Errorf("%w: %w", ErrEndpointRefused, err)
	}
	return nil
}

// cached returns host's endpoint when the entry is present and fresh. Freshness
// is this resolver's own concern and sits on top of the shared bound: a stale
// entry is left in place rather than deleted, since it still holds a slot the
// eviction policy can reclaim and the next successful fetch overwrites it.
func (r *WellKnownEndpointResolver) cached(host string) (string, bool) {
	entry, ok := r.cache.Get(host)
	if !ok || r.now().After(entry.exp) {
		return "", false
	}
	return entry.endpoint, true
}

// store records host's endpoint with a fresh TTL.
func (r *WellKnownEndpointResolver) store(host, endpoint string) {
	r.cache.Put(host, endpointEntry{endpoint: endpoint, exp: r.now().Add(r.ttl)})
}
