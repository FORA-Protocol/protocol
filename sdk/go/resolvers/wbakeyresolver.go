package resolvers

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/clock"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/coalesce"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/wbadir"
)

// WBA-resolution sentinels. AUTHORITY CONTRACT: the resolver surfaces these
// verdicts RAW and makes no security decision on the caller's behalf. Whether a
// revoked/expired/unavailable verdict is authoritative (halt a composite
// resolver, fail closed) or maskable into ErrUnknownKey (fall through to the
// next delegate, e.g. a lazy-registration path) is the CALLER's decision —
// composite ordering and any masking live in the application.
var (
	// ErrUnknownKey re-exports helpers.ErrUnknownKey so the active-key selectors'
	// "no candidate" verdict (empty / nil / all-malformed directory, or a bound that
	// scanned none) is checkable from this package — errors.Is-identical to the
	// sentinel WBAKeyResolver.Resolve surfaces for an unknown thumbprint — without a
	// caller importing helpers directly. It is the DISTINCT counterpart to
	// helpers.ErrKeyOutsideWindow: no candidate at all, versus a candidate that was out of window.
	ErrUnknownKey = helpers.ErrUnknownKey
	// ErrKeyRevoked signals the thumbprint is present in the directory host's
	// current revocation snapshot. It is helpers.ErrKeyRevoked, the sentinel a
	// helpers.KeySource reports, so one sentinel names a revoked key everywhere.
	//
	// Deprecated: use helpers.ErrKeyRevoked, the same sentinel.
	ErrKeyRevoked = helpers.ErrKeyRevoked
	// ErrKeyExpired signals the key exists but is outside its
	// [not_before, not_after) validity window. It is helpers.ErrKeyOutsideWindow.
	//
	// Deprecated: use helpers.ErrKeyOutsideWindow, the same sentinel.
	ErrKeyExpired = helpers.ErrKeyOutsideWindow
	// ErrDirectoryUnavailable signals a document could not be fetched or parsed: a
	// WBA directory, a well-known manifest, a revocation list or a license
	// document. It is deliberately errors.Is-DISTINCT from ErrUnknownKey: a
	// fail-closed composite must be able to halt on a directory outage rather
	// than fall through as if the key were merely unknown. Two of its failures
	// also carry a sentinel of their own, wrapped together with it:
	// ErrDocumentNotFound for a 404, and ErrRedirectRefused for a key directory, a
	// revocation list or a /.well-known/fora.json that answers with a redirect. A
	// check for ErrDirectoryUnavailable still matches both.
	ErrDirectoryUnavailable = errors.New("resolvers: document unavailable")
	// ErrRevocationUnevaluated signals that a key directory declares a
	// revocation_url whose list has never been read (unreachable, unreadable, or
	// off the directory's origin) — so revocation was NEVER EVALUATED, which is
	// distinct from "evaluated and not revoked". The directory is then a discovery
	// failure: every resolver fails closed on it, and none keeps the directory, so
	// the next request reads it again. The refusal carries the token
	// revocation_unevaluated (helpers.RefusalReason).
	ErrRevocationUnevaluated = errors.New("resolvers: key revocation unevaluated")
)

// WBADirectoryPath is the well-known path a WBA identity directory is served at (Web Bot
// Auth; the identity half of the split — the commercial overlay stays in /.well-known/fora.json).
const WBADirectoryPath = wbadir.Path

// WBADirectoryURL builds the full WBA identity-directory URL from a scheme and an
// already-joined host: scheme://host + WBADirectoryPath. An empty scheme defaults
// to https. It is a PURE string function — the host arrives pre-formed (any
// port-join / IPv6 bracketing is the caller's concern, e.g. net.JoinHostPort at
// CachedOfferKeyResolver), there is no env read, and no scheme-in-host detection.
// It is the cross-language oracle for the wba-url-vectors.json parity corpus that
// sdk/python wba_directory_url and sdk/ts wbaDirectoryURL replay. It joins the
// origin and the path through wbadir.URL, the builder the directory fetches and the
// helpers' KeyDirectory use too.
func WBADirectoryURL(scheme, host string) string {
	if scheme == "" {
		scheme = "https"
	}
	return wbadir.URL(scheme + "://" + host)
}

// Defaults mirror the platform reference implementation: the directory itself
// rotates slowly (keys carry validity windows), so an hour TTL is fine; the
// revocation snapshot bounds emergency-revocation latency, so it is polled on
// the 300s cadence (±10% jitter).
const (
	defaultWBADirectoryTTL = time.Hour
	defaultWBAPollInterval = 300 * time.Second

	// defaultWBASyncDebounce bounds how often the unknown-thumbprint force-refresh
	// may fire per directory host. The key resolver runs BEFORE the ed25519
	// signature check and the directory host is the caller-supplied
	// Signature-Agent, so an unauthenticated caller can otherwise drive one
	// outbound directory GET per unknown thumbprint (reflection/amplification +
	// self-DoS). The SSRF-guarded dialer blocks private TARGETS, not the fetch
	// RATE to public hosts — this window is the rate bound.
	defaultWBASyncDebounce = 5 * time.Second

	// wbaRevocationAsOfSkew bounds how far into the future a revocation
	// snapshot's as_of may sit relative to the verifier's clock before it is
	// clamped. A compromised or misconfigured origin cannot then stamp a
	// far-future as_of that would freeze every subsequent (legitimately earlier)
	// snapshot under the monotonic guard — the first-poll integrity bug.
	wbaRevocationAsOfSkew = 300 * time.Second

	// defaultWBAHTTPTimeout bounds the default client of guardedclients.go and the
	// JWKS default, so a slow origin cannot pin the WBA poller or a Resolve call.
	defaultWBAHTTPTimeout = 10 * time.Second
)

// WBAKeyResolverOptions tune a WBAKeyResolver. Zero values are safe defaults.
type WBAKeyResolverOptions struct {
	// HTTP overrides the client used for directory and revocation GETs. When nil,
	// the resolver installs a safe-by-default SSRF-guarded client (see
	// NewGuardedClient): the directory host is derived from request input (the
	// Signature-Agent header) and fetched before the ed25519 check, so the default
	// refuses private/link-local/loopback targets. A client the caller supplies is
	// used as given and is the caller's responsibility (AGENTS.md, "SDK code"). A
	// directory is always fetched over https from the origin the signature's
	// Signature-Agent member names, with no redirect; there is no option that fetches
	// it any other way. A revocation list is read over https with no redirect, and
	// only on the directory's origin.
	HTTP *http.Client
	// RootCAs, when non-nil, is the only set of roots the default client verifies a
	// directory's certificate chain against, in place of the system pool. It applies
	// to the client the resolver builds; a client injected through HTTP is the
	// caller's own and keeps its trust.
	RootCAs *x509.CertPool
	// TTL bounds how long a fetched directory is reused (≤0 → 1 hour).
	TTL time.Duration
	// PollInterval is the base revocation-poll cadence for Run (≤0 → 300s).
	PollInterval time.Duration
	// SyncDebounce bounds how often the unknown-thumbprint force-refresh may fire
	// per directory host (≤0 → 5s). It caps the outbound directory fetches an
	// unauthenticated caller can drive by presenting unknown thumbprints — the
	// resolver runs before the ed25519 check and the host is the caller-supplied
	// Signature-Agent. The TTL-cache refresh path is NOT gated by it; only the
	// self-heal force-fetch on an unknown thumbprint is.
	SyncDebounce time.Duration
	// Now overrides the clock for TTL, revocation and Resolve's validity-window
	// comparisons (nil → time.Now); Key returns a key's window for its caller to
	// judge. Tests inject.
	Now func() time.Time
	// After overrides the poll-tick timer source (nil → time.After). Run calls it
	// once each time it arms the next tick, after the previous refresh completed.
	After func(time.Duration) <-chan time.Time
	// Logger receives best-effort revocation-refresh diagnostics (nil →
	// slog.Default()).
	Logger *slog.Logger
}

// WBAKeyResolver resolves signing keys from WBA identity directories
// (WBADirectoryPath), matching by RFC 7638 thumbprint (the RFC 9421 keyid) —
// never by kid — and enforcing each key's [not_before, not_after) validity
// window plus the host's revocation snapshot. The directory is the origin the
// signature's own covered Signature-Agent member names, threaded into ctx per
// signature by the resolved verify entrypoints (SignatureAgentFromContext). A
// directory is fetched with no redirect and must be served as WBADirectoryMediaType;
// its response signature, present or not, is not read. Directories are cached per
// host with a TTL; revocation snapshots are primed on directory fetch and kept
// fresh by the Run poller. See the sentinel var block for the authority
// contract: revoked/expired/unavailable verdicts surface raw.
type WBAKeyResolver struct {
	http         *http.Client
	ttl          time.Duration
	pollInterval time.Duration
	syncDebounce time.Duration
	now          func() time.Time
	after        func(time.Duration) <-chan time.Time

	dirMu    sync.Mutex
	dirCache map[string]wbaDirEntry

	// sf coalesces a concurrent burst of directory fetches for the same host into
	// ONE in-flight GET (thundering-herd guard on the TTL-refresh AND unknown-
	// thumbprint self-heal paths), which no single caller's context ends. syncMu/lastSync throttle the unknown-thumbprint
	// force-refresh to one per SyncDebounce window per host (anti-amplification).
	sf coalesce.Group[*forav1.WBAFile]
	// refetches shares one unknown-thumbprint refetch decision per host: whether the
	// debounce window admits a read, and that read. A lookup that arrives while one runs
	// joins it, with no moment between the decision and the read in which it could miss it.
	refetches coalesce.Group[*forav1.WBAFile]
	syncMu    sync.Mutex
	lastSync  map[string]time.Time

	book *revocationBook

	// read fetches and decodes the key directory at a base origin: the WBA
	// directory for this resolver, the entitlement key directory for
	// EntitlementKeyResolver, which shares the rest of this code.
	read directoryRead
}

// directoryRead fetches and decodes the key directory at base with client, and
// returns the keys it lists that may be used and its revocation_url. Any failure
// wraps ErrDirectoryUnavailable.
type directoryRead func(ctx context.Context, client *http.Client, base string) (*forav1.WBAFile, error)

// readWBADirectory is the WBA resolver's directoryRead: the directory at
// base + WBADirectoryPath, every key it lists.
func readWBADirectory(ctx context.Context, client *http.Client, base string) (*forav1.WBAFile, error) {
	return fetchWBAFile(ctx, client, wbadir.URL(base))
}

type wbaDirEntry struct {
	file *forav1.WBAFile
	exp  time.Time
}

// NewWBAKeyResolver constructs a WBAKeyResolver with defaults applied.
func NewWBAKeyResolver(opts WBAKeyResolverOptions) *WBAKeyResolver {
	return newKeyDirectoryResolver(opts, readWBADirectory)
}

// newKeyDirectoryResolver constructs the resolver over the directories read reads.
func newKeyDirectoryResolver(opts WBAKeyResolverOptions, read directoryRead) *WBAKeyResolver {
	// Safe by default: block SSRF to internal networks. A client supplied through
	// opts.HTTP is used as given and is the caller's responsibility.
	client := clientOr(opts.HTTP, opts.RootCAs)
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = defaultWBADirectoryTTL
	}
	interval := opts.PollInterval
	if interval <= 0 {
		interval = defaultWBAPollInterval
	}
	debounce := opts.SyncDebounce
	if debounce <= 0 {
		debounce = defaultWBASyncDebounce
	}
	now := clock.Or(opts.Now)
	after := opts.After
	if after == nil {
		after = time.After
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &WBAKeyResolver{
		http:         client,
		ttl:          ttl,
		pollInterval: interval,
		syncDebounce: debounce,
		now:          now,
		after:        after,
		dirCache:     map[string]wbaDirEntry{},
		lastSync:     map[string]time.Time{},
		book:         newRevocationBook(client, now, logger, 0),
		read:         read,
	}
}

// Resolve implements KeyResolver: keyID is an RFC 7638 thumbprint; the
// directory to resolve it against comes from SignatureAgentFromContext. On an
// unknown thumbprint it performs one bounded directory re-fetch (rotation
// self-heal) before giving up. A thumbprint merely ABSENT from the directory
// (e.g. dropped during rotation) yields ErrUnknownKey, never helpers.ErrKeyRevoked:
// removal is not revocation — the authoritative revocation channel is the
// revocation list, so a composite resolver falls through on a removed key.
func (r *WBAKeyResolver) Resolve(ctx context.Context, keyID string) (ed25519.PublicKey, error) {
	return r.ResolveInDirectory(ctx, helpers.SignatureAgentFromContext(ctx), keyID)
}

// ResolveInDirectory implements helpers.DirectoryKeyResolver: Resolve, in the WBA
// directory at the https origin dir and nowhere else. The resolved verify entrypoints
// call it with the origin each signature's Signature-Agent member names, so a
// signature they verify through this resolver names its signer's host
// (helpers.VerifiedRequest.SignerHost).
func (r *WBAKeyResolver) ResolveInDirectory(ctx context.Context, dir, keyID string) (ed25519.PublicKey, error) {
	if dir == "" || keyID == "" {
		return nil, fmt.Errorf("%w: no signature-agent directory for keyid=%q", helpers.ErrUnknownKey, keyID)
	}
	base, host, err := directoryBase(dir)
	if err != nil {
		// A Signature-Agent that does not name a fetchable directory cannot resolve
		// a key here — this is "not a directory", not "the directory is down", so it
		// stays a fall-through verdict. Deliberately NOT worded as "unparseable":
		// most failures reaching here are policy refusals of a perfectly well-formed
		// value, and calling those a parse error misdirects whoever reads the log.
		return nil, fmt.Errorf("%w: cannot resolve signature-agent %q: %w", helpers.ErrUnknownKey, dir, err)
	}
	key, err := r.resolveIn(ctx, base, host, keyID)
	if err != nil {
		return nil, err
	}
	// An RFC 9421 signature has no verifier clock of its own, so Resolve judges the
	// key's window here, at the resolver's clock. Key leaves it to the caller.
	if !wbaKeyActiveAt(key, r.now()) {
		return nil, fmt.Errorf("%w: keyid=%q", helpers.ErrKeyOutsideWindow, keyID)
	}
	return wbaPublicKey(key)
}

// resolveIn finds keyID in the directory of host, read from base, and refuses it
// when it is revoked or its revocation is unevaluated. Its validity window is the
// caller's to judge.
func (r *WBAKeyResolver) resolveIn(ctx context.Context, base, host, keyID string) (*forav1.JsonWebKey, error) {
	f, err := r.wbaFile(ctx, base, host)
	if err != nil {
		return nil, err
	}
	key, f, err := r.keyByThumbprint(ctx, f, base, host, keyID)
	if err != nil {
		return nil, err
	}
	if err := r.usable(f, host, keyID); err != nil {
		return nil, err
	}
	return key, nil
}

// usable refuses a key found in f that is revoked, or whose revocation could not be
// evaluated.
func (r *WBAKeyResolver) usable(f *forav1.WBAFile, host, keyID string) error {
	if r.book.isRevoked(host, keyID) {
		return fmt.Errorf("%w: keyid=%q", helpers.ErrKeyRevoked, keyID)
	}
	return r.book.admit(host, f)
}

// keyByThumbprint finds keyID in f, the directory just read. A thumbprint it does not hold
// earns one force-refresh, and then the answer of the refreshed directory; it returns the
// directory the key was found in.
func (r *WBAKeyResolver) keyByThumbprint(
	ctx context.Context, f *forav1.WBAFile, base, host, keyID string,
) (*forav1.JsonWebKey, *forav1.WBAFile, error) {
	if key, ok := wbaKeyByThumbprint(f, keyID); ok {
		return key, f, nil
	}
	// The force-refresh below bypasses the TTL cache, so it is the lever an
	// unauthenticated caller could pull once per unknown thumbprint. Gate it
	// to one fetch per SyncDebounce window per host: inside the window a lookup
	// starts no fetch. A lookup that arrives while a refetch runs joins it, and is
	// judged by what that read returns, never by the copy it holds; with no refetch
	// running, the thumbprint is reported unknown. Removal-vs-rotation self-heal
	// still works — the first unknown lookup in each window refetches.
	f, err := r.refetch(ctx, base, host)
	if err != nil {
		return nil, nil, err
	}
	if f == nil {
		return nil, nil, fmt.Errorf("%w: keyid=%q host=%q (refresh debounced)", helpers.ErrUnknownKey, keyID, host)
	}
	key, ok := wbaKeyByThumbprint(f, keyID)
	if !ok {
		return nil, nil, fmt.Errorf("%w: keyid=%q host=%q", helpers.ErrUnknownKey, keyID, host)
	}
	return key, f, nil
}

// Run drives the revocation poller until ctx is cancelled. Each tick refreshes
// every known host's revocation snapshot on a ±10%-jittered PollInterval. The
// caller owns the goroutine: `go r.Run(ctx)`; cancelling ctx is the stop.
func (r *WBAKeyResolver) Run(ctx context.Context) {
	for {
		timer := r.after(r.jitteredInterval())
		select {
		case <-ctx.Done():
			return
		case <-timer:
			r.refreshAllRevocations(ctx)
		}
	}
}

// wbaFile returns host's cached directory when fresh, else fetches, stores, and
// primes its revocation snapshot. The per-call fetch is serialized under dirMu's
// release via syncRefresh; a stale entry never blocks a fresh reader.
func (r *WBAKeyResolver) wbaFile(ctx context.Context, base, host string) (*forav1.WBAFile, error) {
	r.dirMu.Lock()
	if e, ok := r.dirCache[host]; ok && r.now().Before(e.exp) {
		r.dirMu.Unlock()
		return e.file, nil
	}
	r.dirMu.Unlock()
	return r.syncRefresh(ctx, base, host)
}

// refetch reads host's directory again for a thumbprint the copy at hand does not list.
// The decision and the read are one shared call per host (refetches): outside the debounce
// window it reads (syncRefresh), and inside it it reads nothing and returns a nil
// directory and no error. A lookup that arrives while a refetch runs joins it and is
// judged by what it returns, because the call is registered before the decision is made.
func (r *WBAKeyResolver) refetch(ctx context.Context, base, host string) (*forav1.WBAFile, error) {
	return r.refetches.Do(ctx, host, maxDirectoryRefresh, func(ctx context.Context) (*forav1.WBAFile, error) {
		if !r.beginSync(host) {
			return nil, nil
		}
		return r.syncRefresh(ctx, base, host)
	})
}

// beginSync reports whether an unknown-thumbprint force-refresh for host may
// proceed now, recording the attempt's timestamp when it does. It admits at most
// one forced refresh per SyncDebounce window per host: an unauthenticated caller
// presenting N unknown thumbprints for one host drives ONE outbound fetch, not N.
// The TTL-cache refresh path (wbaFile) does not call it — a legitimately-expired
// directory always re-fetches.
func (r *WBAKeyResolver) beginSync(host string) bool {
	now := r.now()
	r.syncMu.Lock()
	defer r.syncMu.Unlock()
	if last, ok := r.lastSync[host]; ok && now.Sub(last) < r.syncDebounce {
		return false
	}
	r.lastSync[host] = now
	return true
}

// syncRefresh force-fetches host's WBA directory, bypassing the TTL cache, and
// refreshes its revocation snapshot. A concurrent burst for the same host
// coalesces to ONE in-flight fetch (coalesce.Group) — a thundering herd (many
// callers crossing a TTL boundary, or an unknown-thumbprint burst) issues a
// single GET and shares its result. The shared fetch does not end with the
// context of the caller that started it, so one caller giving up fails no other,
// and it is bounded by maxDirectoryRefresh whatever client was supplied.
//
// The directory is cached only once its revocation list has been read, so a caller
// that arrives while the list is read joins this fetch instead of finding a
// directory whose list is not read yet. A directory whose list was never read, or
// whose revocation_url is off its origin, is a discovery failure: it is refused
// with ErrRevocationUnevaluated and kept nowhere, so the next request reads it again.
func (r *WBAKeyResolver) syncRefresh(ctx context.Context, base, host string) (*forav1.WBAFile, error) {
	return r.sf.Do(ctx, host, maxDirectoryRefresh, func(ctx context.Context) (*forav1.WBAFile, error) {
		f, ferr := r.read(ctx, r.http, base)
		if ferr != nil {
			return nil, ferr
		}
		r.book.refresh(ctx, host, f)
		if err := r.book.admit(host, f); err != nil {
			return nil, err
		}
		r.dirMu.Lock()
		r.dirCache[host] = wbaDirEntry{file: f, exp: r.now().Add(r.ttl)}
		r.dirMu.Unlock()
		return f, nil
	})
}

// maxDirectoryRefresh bounds one shared directory refresh, which no single caller's
// deadline can bound: two document reads, the directory and its revocation list, each
// allowed what a manifest read is.
const maxDirectoryRefresh = 2 * maxManifestFetch
