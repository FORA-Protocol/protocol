package resolvers

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"sync"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// revocationBook holds the revocation snapshot of each key directory a resolver has
// read, and is the one place a revocation_url is polled. WBAKeyResolver and
// CachedOfferKeyResolver each own one, so both anchor, clamp and guard a list by one
// rule, and a directory's list never answers for another directory's keys.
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

// unevaluated reports whether f, the directory read from base for host, declares a
// revocation channel whose list was never fetched, so revocation was never evaluated.
// That is distinct from an empty list, which says nothing is revoked. A
// revocation_url that is not anchored to the directory names no channel: a list
// named anywhere else revokes nothing.
func (b *revocationBook) unevaluated(base, host string, f *forav1.WBAFile) bool {
	revURL := f.GetRevocationUrl()
	if revURL == "" || !wbaRevocationAnchored(base, host, revURL) {
		return false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	_, ok := b.sets[host]
	return !ok
}

// admit is the refusal of a key of directory f by revocation: ErrKeyRevoked for a
// listed key, and ErrRevocationUnevaluated, with the refusal token, for an anchored
// list that was never read.
func (b *revocationBook) admit(base, host string, f *forav1.WBAFile) error {
	if !b.unevaluated(base, host, f) {
		return nil
	}
	return &helpers.RefusalError{
		Reason: reasonRevocationUnevaluated,
		Err:    fmt.Errorf("%w: host=%q", ErrRevocationUnevaluated, host),
	}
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
func (b *revocationBook) refresh(ctx context.Context, base, host string, f *forav1.WBAFile) {
	revURL := f.GetRevocationUrl()
	if revURL == "" {
		return
	}
	// Anchor the revocation_url to the directory before polling it. A WBA
	// directory that names a revocation_url on a different host would otherwise
	// steer the poller at an arbitrary target every cadence — cross-host polling
	// and SSRF amplification. The SCHEME is anchored for the same reason: the
	// value is chosen by the directory, so a directory served over https naming a
	// plaintext revocation_url on its own host would pass a host-only check and be
	// polled in the clear, where an on-path answer carrying a newer as_of and an
	// empty list wipes every revocation — the monotonic guard accepts it. Only a
	// same-scheme, same-host-or-subdomain revocation_url is fetched; a mismatch is
	// logged and skipped, leaving the prior snapshot.
	if !wbaRevocationAnchored(base, host, revURL) {
		b.logger.WarnContext(ctx, "revocation_url not anchored to directory; skipping poll",
			"host", host, "base", base, "revocation_url", revURL)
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
	bases := make(map[string]string, len(r.dirCache))
	for host, e := range r.dirCache {
		entries[host] = e.file
		bases[host] = r.dirBase[host]
	}
	r.dirMu.Unlock()
	for host, f := range entries {
		r.book.refresh(ctx, bases[host], host, f)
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
