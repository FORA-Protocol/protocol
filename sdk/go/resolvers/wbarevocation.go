package resolvers

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// revocationBook holds the revocation snapshot of each key directory a resolver has
// read, and is the one place a revocation_url is polled. WBAKeyResolver and
// CachedOfferKeyResolver each own one, so both keep a list on its directory's origin,
// clamp and guard it by one rule, and a directory's list never answers for another
// directory's keys.
type revocationBook struct {
	http   *http.Client
	now    func() time.Time
	logger *slog.Logger
	// limit bounds the number of directories held; 0 holds every one.
	limit int

	mu   sync.RWMutex
	sets map[string]wbaRevSet
}

type wbaRevSet struct {
	thumbprints map[string]struct{}
	asOf        time.Time
}

func newRevocationBook(client *http.Client, now func() time.Time, logger *slog.Logger, limit int) *revocationBook {
	return &revocationBook{http: client, now: now, logger: logger, limit: limit, sets: map[string]wbaRevSet{}}
}

func (b *revocationBook) isRevoked(host, thumbprint string) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	set, ok := b.sets[host]
	if !ok {
		return false
	}
	_, revoked := set.thumbprints[thumbprint]
	return revoked
}

// unevaluated reports whether f, the directory read for host, declares a
// revocation channel whose list was never read, so revocation was never evaluated.
// That is distinct from an empty list, which says nothing is revoked. A
// revocation_url off the directory's origin names a channel no list can be read
// from, so it is never evaluated either.
func (b *revocationBook) unevaluated(host string, f *forav1.WBAFile) bool {
	revURL := f.GetRevocationUrl()
	if revURL == "" {
		return false
	}
	if revocationOnOrigin(host, revURL) != nil {
		return true
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	_, ok := b.sets[host]
	return !ok
}

// admit is the refusal of a key of directory f by revocation: ErrRevocationUnevaluated,
// with the refusal token, for a list that was never read or that sits off the
// directory's origin. Profile 1.1 makes either a discovery failure of the directory:
// a key counts only after its list has been read once.
func (b *revocationBook) admit(host string, f *forav1.WBAFile) error {
	if !b.unevaluated(host, f) {
		return nil
	}
	return &helpers.RefusalError{
		Reason: reasonRevocationUnevaluated,
		Err:    fmt.Errorf("%w: host=%q", ErrRevocationUnevaluated, host),
	}
}

// revocationOnOrigin checks a directory's revocation_url against the directory's
// host under the profile 1.1 rule: "https://", then the directory's host, then a
// path, and nothing else. Userinfo, a port (443 written out included), a query, a
// fragment or another host makes it invalid. The hosts are compared as parsed hosts
// (helpers.ParseHost), port included, never as string prefixes, so a directory served
// on a port other than 443 names no valid revocation_url.
func revocationOnOrigin(host, revURL string) error {
	dir, err := helpers.ParseHost(host)
	if err != nil {
		return fmt.Errorf("the directory's host %q is not a bare host", host)
	}
	u, err := url.Parse(revURL)
	if err != nil {
		return fmt.Errorf("revocation_url %q does not parse", revURL)
	}
	if err := revocationURLShape(u, revURL); err != nil {
		return err
	}
	if listed, err := helpers.ParseHost(u.Host); err != nil || listed != dir {
		return fmt.Errorf("revocation_url %q is off the directory's origin %s", revURL, dir)
	}
	return nil
}

// revocationURLShape refuses a revocation_url u, raw as written, that is anything but
// "https://", a host and a path: another scheme, userinfo, a port, a query, a fragment
// or no path.
func revocationURLShape(u *url.URL, raw string) error {
	switch {
	case u.Scheme != "https" || u.Opaque != "" || u.User != nil:
		return fmt.Errorf("revocation_url %q is not an https URL without userinfo", raw)
	case u.Port() != "" || strings.HasSuffix(u.Host, ":"):
		return fmt.Errorf("revocation_url %q names a port", raw)
	}
	return revocationURLPath(u, raw)
}

// revocationURLPath refuses a revocation_url with a query, a fragment or no path.
func revocationURLPath(u *url.URL, raw string) error {
	switch {
	case u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#"):
		return fmt.Errorf("revocation_url %q carries a query or a fragment", raw)
	case !strings.HasPrefix(u.EscapedPath(), "/") || u.EscapedPath() == "/":
		return fmt.Errorf("revocation_url %q names no path", raw)
	}
	return nil
}

// Revoked reports whether keyID (an RFC 7638 thumbprint) is on the revocation
// list of the key directory `directory` names, and on no other list. A list
// covers only its own directory's keys: no party's list revokes another party's
// key, even when it names that key's thumbprint, so a list fetched from any other
// directory never answers here.
//
// directory is a directory reference in the form Resolve reads off a
// Signature-Agent member — an https origin or a bare host — and it is normalized
// the same way. Its host names the same directory as a fetched one under the
// request-recipient identity rule: case is folded, and a port of 443 written out
// is the same as none. A reference that is empty or names no fetchable directory
// answers false, as does an empty keyID.
//
// The answer is membership, INDEPENDENT of whether the directory still lists the
// key. Resolve gates a key only when the directory lists it (removal is not
// revocation); a key resolved from another source — e.g. a static bootstrap
// file holding a copy of that party's key — is invisible to that path, so a
// composite resolver consults this to fail closed against the key owner's own
// revocation list. A directory's list is known once the directory has been
// fetched (Resolve loads it; Run keeps it fresh), including a directory that
// lists no key, since a party that removed every key may still revoke the copies
// held elsewhere. Before that it answers false: this accessor reports membership
// only, never an outage, and the caller decides whether an unevaluated revocation
// channel is itself fail-closed.
func (r *WBAKeyResolver) Revoked(keyID, directory string) bool {
	if keyID == "" || directory == "" {
		return false
	}
	_, host, err := directoryBase(directory)
	if err != nil {
		return false
	}
	return r.book.listed(host, keyID)
}

// listed reports whether keyID is on the list of the directory host names, under the
// recipient-identity rule (sameDirectoryHost).
func (b *revocationBook) listed(host, keyID string) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for fetched, set := range b.sets {
		if fetched != host && !sameDirectoryHost(fetched, host) {
			continue
		}
		if _, ok := set.thumbprints[keyID]; ok {
			return true
		}
	}
	return false
}

// sameDirectoryHost reports whether two directory hosts name one party under the
// request-recipient identity rule that Requester.domain is compared by: case
// folded, a port of 443 written out the same as none, a subdomain a different
// party. Hosts that rule cannot read (an IP literal, an internationalized name)
// match only when spelled identically, which the caller checks first.
func sameDirectoryHost(a, b string) bool {
	v, err := helpers.CheckAudience(a, b)
	return err == nil && v == helpers.AudienceAccepted
}

// refresh replaces host's revocation snapshot from f's revocation_url.
// Best-effort: a fetch failure leaves the prior snapshot in place and is logged,
// never propagated (a stale-but-present snapshot is safer than dropping revocations
// on a transient blip); a list that was never read leaves none, and admit refuses.
func (b *revocationBook) refresh(ctx context.Context, host string, f *forav1.WBAFile) {
	revURL := f.GetRevocationUrl()
	if revURL == "" {
		return
	}
	// A list off the directory's origin is never polled: the directory is fetched
	// from whichever origin a signature's Signature-Agent member names, before the
	// signature is checked, so a list named anywhere else would let any party aim
	// the poller wherever it liked.
	if err := revocationOnOrigin(host, revURL); err != nil {
		b.logger.WarnContext(ctx, "revocation_url refused; skipping poll", "host", host, "err", err)
		return
	}
	list, err := fetchRevocationList(ctx, b.http, revURL)
	if err != nil {
		b.logger.WarnContext(ctx, "revocation refresh failed",
			"host", host, "revocation_url", revURL, "err", err)
		return
	}
	// Clamp a future as_of to now+skew so a compromised origin cannot seed a
	// far-future baseline that permanently freezes later (legitimately earlier)
	// snapshots under the monotonic guard below — the first-poll integrity bug.
	asOf := list.GetAsOf().AsTime()
	if ceiling := b.now().Add(wbaRevocationAsOfSkew); asOf.After(ceiling) {
		asOf = ceiling
	}
	set := make(map[string]struct{}, len(list.GetRevoked()))
	for _, tp := range list.GetRevoked() {
		set[tp] = struct{}{}
	}
	b.store(ctx, host, wbaRevSet{thumbprints: set, asOf: asOf})
}

// store keeps next as host's snapshot unless it is a rollback.
func (b *revocationBook) store(ctx context.Context, host string, next wbaRevSet) {
	b.mu.Lock()
	prev, ok := b.sets[host]
	// Monotonic guard: a successful fetch whose as_of is not strictly newer than
	// the snapshot already held is a rollback (stale cache, replayed prior
	// snapshot, regressed document) and is ignored — a revoked thumbprint must
	// not be silently un-revoked. The guard fires only once a real snapshot has
	// been seeded; the first seed is always accepted.
	rollback := ok && !next.asOf.After(prev.asOf)
	if !rollback {
		b.makeRoom(host)
		b.sets[host] = next
	}
	b.mu.Unlock()
	if rollback {
		b.logger.WarnContext(ctx, "revocation rollback ignored",
			"host", host, "fetched_as_of", next.asOf, "held_as_of", prev.asOf)
	}
}

// makeRoom drops one other directory when host would exceed the limit. A dropped
// directory is read again before one of its keys is used, so nothing is admitted
// unscreened. The caller holds the lock.
func (b *revocationBook) makeRoom(host string) {
	if _, held := b.sets[host]; held || b.limit == 0 || len(b.sets) < b.limit {
		return
	}
	for other := range b.sets {
		delete(b.sets, other)
		return
	}
}

func (r *WBAKeyResolver) refreshAllRevocations(ctx context.Context) {
	r.dirMu.Lock()
	entries := make(map[string]*forav1.WBAFile, len(r.dirCache))
	for host, e := range r.dirCache {
		entries[host] = e.file
	}
	r.dirMu.Unlock()
	for host, f := range entries {
		r.book.refresh(ctx, host, f)
	}
}

// jitteredInterval returns PollInterval ±10% to avoid synchronized polling.
func (r *WBAKeyResolver) jitteredInterval() time.Duration {
	delta := int64(r.pollInterval) / 10
	if delta <= 0 {
		return r.pollInterval
	}
	n, err := rand.Int(rand.Reader, big.NewInt(2*delta+1))
	if err != nil {
		return r.pollInterval
	}
	return time.Duration(int64(r.pollInterval) + n.Int64() - delta)
}
