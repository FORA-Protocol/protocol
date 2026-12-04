package resolvers

import (
	"context"
	"crypto/rand"
	"math/big"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

func (r *WBAKeyResolver) isRevoked(host, thumbprint string) bool {
	r.revMu.RLock()
	defer r.revMu.RUnlock()
	set, ok := r.revoked[host]
	if !ok {
		return false
	}
	_, revoked := set.thumbprints[thumbprint]
	return revoked
}

// revocationSnapshotPresent reports whether a revocation snapshot has ever been
// fetched for host. This is DISTINCT from "the snapshot is empty": an empty
// snapshot means revocation WAS evaluated and nothing is revoked, whereas an
// absent snapshot means revocation was never evaluated (revocation_url
// unreachable / not host-anchored / not yet polled).
func (r *WBAKeyResolver) revocationSnapshotPresent(host string) bool {
	r.revMu.RLock()
	defer r.revMu.RUnlock()
	_, ok := r.revoked[host]
	return ok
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
	_, host, err := r.directoryBase(directory)
	if err != nil {
		return false
	}
	r.revMu.RLock()
	defer r.revMu.RUnlock()
	for fetched, set := range r.revoked {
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

// refreshRevocationFor replaces host's revocation snapshot from f's
// revocation_url. Best-effort: a fetch failure leaves the prior snapshot in
// place and is logged, never propagated (a stale-but-present snapshot is safer
// than dropping revocations on a transient blip).
func (r *WBAKeyResolver) refreshRevocationFor(
	ctx context.Context, base, host string, f *forav1.WBAFile,
) {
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
		r.logger.WarnContext(ctx, "revocation_url not anchored to directory; skipping poll",
			"host", host, "base", base, "revocation_url", revURL)
		return
	}
	list, err := fetchRevocationList(ctx, r.http, revURL)
	if err != nil {
		r.logger.WarnContext(ctx, "revocation refresh failed",
			"host", host, "revocation_url", revURL, "err", err)
		return
	}
	// Clamp a future as_of to now+skew so a compromised origin cannot seed a
	// far-future baseline that permanently freezes later (legitimately earlier)
	// snapshots under the monotonic guard below — the first-poll integrity bug.
	asOf := list.GetAsOf().AsTime()
	if ceiling := r.now().Add(wbaRevocationAsOfSkew); asOf.After(ceiling) {
		asOf = ceiling
	}
	set := make(map[string]struct{}, len(list.GetRevoked()))
	for _, tp := range list.GetRevoked() {
		set[tp] = struct{}{}
	}
	r.revMu.Lock()
	prev, ok := r.revoked[host]
	// Monotonic guard: a successful fetch whose as_of is not strictly newer than
	// the snapshot already held is a rollback (stale cache, replayed prior
	// snapshot, regressed document) and is ignored — a revoked thumbprint must
	// not be silently un-revoked. The guard fires only once a real snapshot has
	// been seeded; the first seed is always accepted.
	rollback := ok && !asOf.After(prev.asOf)
	if !rollback {
		r.revoked[host] = wbaRevSet{thumbprints: set, asOf: asOf}
	}
	r.revMu.Unlock()
	if rollback {
		r.logger.WarnContext(ctx, "revocation rollback ignored",
			"host", host, "fetched_as_of", asOf, "held_as_of", prev.asOf)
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
		r.refreshRevocationFor(ctx, bases[host], host, f)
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
