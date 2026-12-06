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

	"golang.org/x/sync/singleflight"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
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
	// ErrKeyExpired: no candidate at all, versus a candidate that was out of window.
	ErrUnknownKey = helpers.ErrUnknownKey
	// ErrKeyRevoked signals the thumbprint is present in the directory host's
	// current revocation snapshot.
	ErrKeyRevoked = errors.New("resolvers: key revoked")
	// ErrKeyExpired signals the key exists but is outside its
	// [not_before, not_after) validity window.
	ErrKeyExpired = errors.New("resolvers: key outside validity window")
	// ErrDirectoryUnavailable signals a document could not be fetched or parsed: a
	// WBA directory, a well-known manifest, a revocation list or a license
	// document. It is deliberately errors.Is-DISTINCT from ErrUnknownKey: a
	// fail-closed composite must be able to halt on a directory outage rather
	// than fall through as if the key were merely unknown. Two of its failures
	// also carry a sentinel of their own, wrapped together with it:
	// ErrDocumentNotFound for a 404, and ErrRedirectRefused for a key directory
	// that answers with a redirect. A check for ErrDirectoryUnavailable still
	// matches both.
	ErrDirectoryUnavailable error = &helpers.RefusalError{
		Reason: "directory_unavailable", Err: errors.New("resolvers: document unavailable"),
	}
	// ErrRevocationUnevaluated signals that the key resolved, but its directory
	// declares a revocation_url whose snapshot has never been fetched (unreachable
	// or not host-anchored) — so revocation was NEVER EVALUATED, which is distinct
	// from "evaluated and not revoked". Only surfaced when RequireRevocation is
	// set; the default keeps the prior best-effort behavior. It lets a caller that
	// treats revocation as mandatory fail closed instead of trusting an
	// unevaluated key.
	ErrRevocationUnevaluated = errors.New("resolvers: key revocation unevaluated")
)

// WBADirectoryPath is the well-known path a WBA identity directory is served at (Web Bot
// Auth; the identity half of the split — the commercial overlay stays in /.well-known/fora.json).
const WBADirectoryPath = wbadir.Path

// WBADirectoryURL builds the full WBA identity-directory URL from a scheme and an
// already-joined host: scheme://host + WBADirectoryPath. An empty scheme defaults
// to https. It is a PURE string function — the host arrives pre-formed (any
// port-join / IPv6 bracketing is the caller's concern, e.g. net.JoinHostPort at
// NewWBADirectoryFetcher), there is no env read, and no scheme-in-host detection.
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
	// Signature-Agent member names; there is no option that fetches it any other way.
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
	// Now overrides the clock for TTL and validity-window comparisons (nil →
	// time.Now). Tests inject.
	Now func() time.Time
	// After overrides the poll-tick timer source (nil → time.After). Tests
	// inject a deterministic clock.
	After func(time.Duration) <-chan time.Time
	// RequireRevocation makes Resolve fail closed with ErrRevocationUnevaluated
	// when a key's directory declares a revocation_url but no snapshot has been
	// fetched (unreachable or not host-anchored) — i.e. revocation could not be
	// evaluated. Default false keeps the best-effort behavior (a declared-but-
	// unreachable revocation channel does not block resolution). Set it where a
	// revoked-key must never resolve even if the revocation channel is down.
	RequireRevocation bool
	// Logger receives best-effort revocation-refresh diagnostics (nil →
	// slog.Default()).
	Logger *slog.Logger
	// OnPollArmed and OnPollCycle are optional determinism seams for the Run
	// poller (nil in production). OnPollArmed fires each time the poller has
	// registered its next tick timer and is about to block; OnPollCycle fires
	// after each completed refresh. A deterministic-clock test waits for
	// OnPollArmed, advances the clock to fire the tick, then waits for
	// OnPollCycle — proving a poll boundary was crossed without sleeping.
	OnPollArmed func()
	OnPollCycle func()
}

// WBAKeyResolver resolves signing keys from WBA identity directories
// (WBADirectoryPath), matching by RFC 7638 thumbprint (the RFC 9421 keyid) —
// never by kid — and enforcing each key's [not_before, not_after) validity
// window plus the host's revocation snapshot. The directory is the origin the
// signature's own covered Signature-Agent member names, threaded into ctx per
// signature by the resolved verify entrypoints (SignatureAgentFromContext). A
// directory is fetched with no redirect, must be served as WBADirectoryMediaType,
// and only the keys that signed its response are ever handed out. Directories are cached per
// host with a TTL; revocation snapshots are primed on directory fetch and kept
// fresh by the Run poller. See the sentinel var block for the authority
// contract: revoked/expired/unavailable verdicts surface raw.
type WBAKeyResolver struct {
	http              *http.Client
	ttl               time.Duration
	pollInterval      time.Duration
	syncDebounce      time.Duration
	now               func() time.Time
	after             func(time.Duration) <-chan time.Time
	requireRevocation bool
	logger            *slog.Logger
	onPollArmed       func()
	onPollCycle       func()

	dirMu    sync.Mutex
	dirCache map[string]wbaDirEntry
	dirBase  map[string]string // host → scheme://host base for poller re-fetch

	// sf coalesces a concurrent burst of directory fetches for the same host into
	// ONE in-flight GET (thundering-herd guard on the TTL-refresh AND unknown-
	// thumbprint self-heal paths). syncMu/lastSync throttle the unknown-thumbprint
	// force-refresh to one per SyncDebounce window per host (anti-amplification).
	sf       singleflight.Group
	syncMu   sync.Mutex
	lastSync map[string]time.Time

	revMu   sync.RWMutex
	revoked map[string]wbaRevSet
}

type wbaDirEntry struct {
	file *forav1.WBAFile
	exp  time.Time
}

type wbaRevSet struct {
	thumbprints map[string]struct{}
	asOf        time.Time
}

// NewWBAKeyResolver constructs a WBAKeyResolver with defaults applied.
func NewWBAKeyResolver(opts WBAKeyResolverOptions) *WBAKeyResolver {
	client := opts.HTTP
	if client == nil {
		// Safe by default: block SSRF to internal networks. A client supplied through
		// opts.HTTP is used as given and is the caller's responsibility.
		client = guardedClient(opts.RootCAs)
	}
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
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	after := opts.After
	if after == nil {
		after = time.After
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &WBAKeyResolver{
		http:              client,
		ttl:               ttl,
		pollInterval:      interval,
		syncDebounce:      debounce,
		now:               now,
		after:             after,
		requireRevocation: opts.RequireRevocation,
		logger:            logger,
		onPollArmed:       opts.OnPollArmed,
		onPollCycle:       opts.OnPollCycle,
		dirCache:          map[string]wbaDirEntry{},
		dirBase:           map[string]string{},
		lastSync:          map[string]time.Time{},
		revoked:           map[string]wbaRevSet{},
	}
}

// Resolve implements KeyResolver: keyID is an RFC 7638 thumbprint; the
// directory to resolve it against comes from SignatureAgentFromContext. On an
// unknown thumbprint it performs one bounded directory re-fetch (rotation
// self-heal) before giving up. A thumbprint merely ABSENT from the directory
// (e.g. dropped during rotation) yields ErrUnknownKey, never ErrKeyRevoked:
// removal is not revocation — the authoritative revocation channel is the
// revocation list, so a composite resolver falls through on a removed key.
func (r *WBAKeyResolver) Resolve(ctx context.Context, keyID string) (ed25519.PublicKey, error) {
	dir := helpers.SignatureAgentFromContext(ctx)
	if dir == "" || keyID == "" {
		return nil, fmt.Errorf("%w: no signature-agent directory for keyid=%q", helpers.ErrUnknownKey, keyID)
	}
	base, host, err := r.directoryBase(dir)
	if err != nil {
		// A Signature-Agent that does not name a fetchable directory cannot resolve
		// a key here — this is "not a directory", not "the directory is down", so it
		// stays a fall-through verdict. Deliberately NOT worded as "unparseable":
		// most failures reaching here are policy refusals of a perfectly well-formed
		// value, and calling those a parse error misdirects whoever reads the log.
		return nil, fmt.Errorf("%w: cannot resolve signature-agent %q: %w", helpers.ErrUnknownKey, dir, err)
	}
	f, err := r.wbaFile(ctx, base, host)
	if err != nil {
		return nil, err
	}
	key, f, err := r.keyByThumbprint(ctx, f, base, host, keyID)
	if err != nil {
		return nil, err
	}
	if err := r.usable(f, key, host, keyID); err != nil {
		return nil, err
	}
	return wbaPublicKey(key)
}

// usable refuses a key found in f that is revoked, whose revocation could not be
// evaluated where the caller requires it, or that is outside its validity window.
func (r *WBAKeyResolver) usable(f *forav1.WBAFile, key *forav1.JsonWebKey, host, keyID string) error {
	if r.isRevoked(host, keyID) {
		return fmt.Errorf("%w: keyid=%q", ErrKeyRevoked, keyID)
	}
	// Fail-closed on unevaluated revocation: the directory advertises a
	// revocation channel but we hold no snapshot for it, so we cannot assert the
	// key is un-revoked. Only enforced when the caller opted into RequireRevocation.
	if r.requireRevocation && f.GetRevocationUrl() != "" && !r.revocationSnapshotPresent(host) {
		return fmt.Errorf("%w: keyid=%q host=%q", ErrRevocationUnevaluated, keyID, host)
	}
	if !wbaKeyActiveAt(key, r.now()) {
		return fmt.Errorf("%w: keyid=%q", ErrKeyExpired, keyID)
	}
	return nil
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
	// to one fetch per SyncDebounce window per host: outside the window the
	// thumbprint is reported unknown WITHOUT a fetch. Removal-vs-rotation
	// self-heal still works — the first unknown lookup in each window refetches.
	if !r.beginSync(host) {
		return nil, nil, fmt.Errorf("%w: keyid=%q host=%q (refresh debounced)", helpers.ErrUnknownKey, keyID, host)
	}
	f, err := r.syncRefresh(ctx, base, host)
	if err != nil {
		return nil, nil, err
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
		wbaNotify(r.onPollArmed)
		select {
		case <-ctx.Done():
			return
		case <-timer:
			r.refreshAllRevocations(ctx)
			wbaNotify(r.onPollCycle)
		}
	}
}

// wbaNotify invokes a determinism-seam hook when set (nil in production).
func wbaNotify(hook func()) {
	if hook != nil {
		hook()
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
// coalesces to ONE in-flight fetch via singleflight — a thundering herd (many
// callers crossing a TTL boundary, or an unknown-thumbprint burst) issues a
// single GET and shares its result.
func (r *WBAKeyResolver) syncRefresh(ctx context.Context, base, host string) (*forav1.WBAFile, error) {
	v, err, _ := r.sf.Do(host, func() (any, error) {
		f, ferr := r.fetchDirectory(ctx, base)
		if ferr != nil {
			return nil, ferr
		}
		r.dirMu.Lock()
		r.dirCache[host] = wbaDirEntry{file: f, exp: r.now().Add(r.ttl)}
		r.dirBase[host] = base
		r.dirMu.Unlock()
		r.refreshRevocationFor(ctx, base, host, f)
		return f, nil
	})
	if err != nil {
		return nil, err
	}
	f, ok := v.(*forav1.WBAFile)
	if !ok {
		return nil, fmt.Errorf("%w: internal fetch result type", ErrDirectoryUnavailable)
	}
	return f, nil
}

// fetchDirectory GETs and decodes the WBA directory at base. Any transport,
// status, or decode failure wraps ErrDirectoryUnavailable — see the sentinel
// contract: a directory outage must stay distinguishable from an unknown key.
func (r *WBAKeyResolver) fetchDirectory(ctx context.Context, base string) (*forav1.WBAFile, error) {
	return fetchWBAFile(ctx, r.http, wbadir.URL(base), r.now())
}
