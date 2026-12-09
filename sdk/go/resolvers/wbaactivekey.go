package resolvers

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// wbaKeyByThumbprint returns the key in f whose RFC 7638 thumbprint equals
// thumbprint (the RFC 9421 keyid) and whether it was found. Each key's
// thumbprint is computed locally from its decoded public key; keys with an
// undecodable x are skipped.
func wbaKeyByThumbprint(f *forav1.WBAFile, thumbprint string) (*forav1.JsonWebKey, bool) {
	if f == nil || thumbprint == "" {
		return nil, false
	}
	for _, k := range f.GetKeys() {
		if tp, ok := wbaThumbprint(k); ok && tp == thumbprint {
			return k, true
		}
	}
	return nil, false
}

// wbaThumbprint is the RFC 7638 thumbprint of k, and false when k is not an Ed25519
// key the SDK reads.
func wbaThumbprint(k *forav1.JsonWebKey) (string, bool) {
	pub, err := wbaPublicKey(k)
	if err != nil {
		return "", false
	}
	tp, err := helpers.Thumbprint(pub)
	return tp, err == nil
}

// wbaPublicKey decodes k's Ed25519 public key, the one decoder every directory key
// goes through: the resolvers, the entitlement key directory and the active-key
// selectors. Explicit post-unmarshal field checks (kty/crv/x length) stand in for
// schema validation of the wire doc, and a key that encodes a point of low order is
// refused as helpers.ThumbprintBytes refuses it, with the reason low_order_key: such
// a key is never valid, because anyone can forge a signature it verifies.
func wbaPublicKey(k *forav1.JsonWebKey) (ed25519.PublicKey, error) {
	if !strings.EqualFold(k.GetKty(), "OKP") || !strings.EqualFold(k.GetCrv(), "Ed25519") {
		return nil, fmt.Errorf("resolvers: unsupported key type kty=%q crv=%q", k.GetKty(), k.GetCrv())
	}
	raw, err := base64.RawURLEncoding.DecodeString(k.GetX())
	if err != nil {
		return nil, fmt.Errorf("resolvers: decode jwk x: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("resolvers: jwk x length %d != %d", len(raw), ed25519.PublicKeySize)
	}
	if _, err := helpers.ThumbprintBytes(raw); err != nil {
		return nil, fmt.Errorf("resolvers: jwk x: %w", err)
	}
	return ed25519.PublicKey(raw), nil
}

// decodeJWK decodes one key of a JWK Set as served, a raw JSON member, as the generated
// message (unknown members ignored), and its public key through wbaPublicKey. A reader
// that takes a set's keys one at a time decodes each through it, so one key that does
// not decode, or that wbaPublicKey refuses, is that key's failure and not the set's.
func decodeJWK(raw json.RawMessage) (*forav1.JsonWebKey, ed25519.PublicKey, error) {
	var k forav1.JsonWebKey
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(raw, &k); err != nil {
		return nil, nil, fmt.Errorf("resolvers: decode jwk: %w", err)
	}
	pub, err := wbaPublicKey(&k)
	if err != nil {
		return nil, nil, err
	}
	return &k, pub, nil
}

// ActiveKeyScanOptions tunes the document-order scan the ActiveEd25519Key* faces
// perform. The zero value — and omitting it entirely — scans the WHOLE directory,
// UNBOUNDED, which is the safe default: a silent cap makes a valid key at a high
// document position permanently unselectable AND indistinguishable from "no active
// key" (a DoS-by-directory-padding footgun), so a bound is now opt-IN, never the
// default.
//
// It follows the file's options-struct convention (cf. WBAKeyResolverOptions),
// replacing the former variadic maxScan ...int that silently honored only its first
// argument. The faces still accept it variadically (opts ...ActiveKeyScanOptions) so
// the common unbounded call omits it entirely; at most ONE options value is honored
// (the first).
type ActiveKeyScanOptions struct {
	// MaxScan optionally bounds how many keys are examined in document order. nil
	// (the zero value) scans EVERY key — unbounded. A non-nil bound caps the scan at
	// max(0, *MaxScan) keys: 0 or negative scans none. When a non-nil positive bound
	// is exhausted without selecting a key AND the directory holds MORE keys than the
	// bound, the exhaustion is LOGGED (a valid key beyond the cap is unreachable), so a
	// bounded miss is never silently indistinguishable from a genuine "no active key".
	MaxScan *int
	// Logger receives the explicit-bound exhaustion warning (nil → slog.Default()).
	// Consulted ONLY on the bounded-exhaustion path; the unbounded default never logs.
	Logger *slog.Logger
}

// ActiveEd25519Key selects an identity's window-active Ed25519 signing key from a WBA
// directory BY DOCUMENT ORDER, complementing WBAKeyResolver (which matches a KNOWN
// thumbprint). It iterates directory.GetKeys() in document order and returns the
// FIRST key that passes ALL of: window-active ([not_before, not_after) half-open
// covers now, both bounds RFC 3339-parseable — a missing/unparseable bound makes the
// key inactive); kty=="OKP" && crv=="Ed25519" (matched CASE-INSENSITIVELY — a
// deliberate lenient SDK convention: RFC 7517/8037 specify the exact-case "OKP" /
// "Ed25519", but all three SDKs accept any case IDENTICALLY so a case-varying
// directory resolves the SAME key everywhere); and a present x that base64url-decodes
// to exactly 32 bytes and does not encode a point of low order (wbaPublicKey). Any key
// failing any check is skipped and iteration continues.
//
// SELECTION IS NOT NORMATIVE: the result is the first window-active key in document
// order, which is this SDK's deterministic tie-break — NOT "the current key". The
// protocol permits several simultaneously-active keys during overlap rotation and
// defines no "first", so callers must not read a normative meaning into the choice.
//
// By default the WHOLE directory is scanned; pass ActiveKeyScanOptions.MaxScan to
// bound it. It returns (nil, ErrUnknownKey) when NO well-formed candidate key exists
// in the scanned range (empty / nil / every key malformed, of another type or of low
// order / bound scans none), or
// (nil, helpers.ErrKeyOutsideWindow) when a well-formed candidate existed but none was selectable
// (all out of window / all revoked). Byte-parity with the Python active_ed25519_key /
// TS activeEd25519Key oracles.
//
// REVOCATION: this selector screens ONLY validity windows and key well-formedness —
// it does NOT consult any revocation channel. A key that was emergency-revoked but
// is still window-active in a (possibly CDN-cached) directory WILL be selected. A
// caller on a VERIFICATION path MUST NOT trust the result until it has screened the
// selected key's RFC 7638 thumbprint against the revocation list of the directory it
// came from (WBAKeyResolver.Revoked with that directory, or a snapshot of that
// list); otherwise adopting this selector defeats emergency revocation. Prefer
// ActiveEd25519KeyScreened, which folds that screen into selection. This bare form is
// for non-verification callers only.
func ActiveEd25519Key(
	directory *forav1.WBAFile,
	now time.Time,
	opts ...ActiveKeyScanOptions,
) (ed25519.PublicKey, error) {
	pub, _, err := selectActiveEd25519Key(directory, now, nil, opts...)
	return pub, err
}

// ActiveEd25519KeyWithExpiry runs the IDENTICAL document-order selection as
// ActiveEd25519Key but ALSO returns the selected key's not_after (its
// [not_before, not_after) upper bound). A downstream caller — e.g. an offer-key
// cache — clamps its cache TTL to min(now+ttl, not_after) with the returned
// time.Time so a cached key never outlives its validity window; the plain
// ActiveEd25519Key drops it. The not_after is guaranteed parseable because
// selection required it (wbaKeyWindow refuses a key whose window bounds do not
// parse). It returns the same (ErrUnknownKey / helpers.ErrKeyOutsideWindow) not-found sentinels
// ActiveEd25519Key surfaces when no key qualifies. Byte-parity with the Python
// active_ed25519_key_with_expiry / TS activeEd25519KeyWithExpiry oracles.
//
// REVOCATION: like ActiveEd25519Key, this bare form does NOT consult revocation —
// it can return a window-active-but-revoked key. A VERIFICATION path MUST screen
// the result against the revoked-thumbprint set, or use the revocation-aware
// ActiveEd25519KeyWithExpiryScreened instead.
func ActiveEd25519KeyWithExpiry(
	directory *forav1.WBAFile,
	now time.Time,
	opts ...ActiveKeyScanOptions,
) (ed25519.PublicKey, time.Time, error) {
	return selectActiveEd25519Key(directory, now, nil, opts...)
}

// ActiveEd25519KeyScreened is ActiveEd25519Key made REVOCATION-AWARE: it runs the
// same document-order window + well-formedness selection but ALSO skips any key
// whose RFC 7638 thumbprint `revoked` reports true, so a window-active-but-revoked
// key is never returned. It is the selector a VERIFICATION path adopts — folding
// the revoked-set screen the bare ActiveEd25519Key leaves to the caller into
// selection itself, so an emergency-revoked key still listed in a CDN-cached
// directory is passed over for the next active, non-revoked key. `revoked` is
// REQUIRED: a nil predicate screens nothing (equivalent to the bare selector and
// unsafe on a verification path). Pass one over the revocation list of the
// directory being selected from — e.g. func(tp string) bool { return
// wba.Revoked(tp, directory) } — or, for a caller with no revocation channel, an
// explicit func(string) bool { return false } to make the waiver visible. The
// thumbprint is computed with helpers.Thumbprint (RFC 7638) — the SAME primitive
// WBAKeyResolver.Resolve keys on. Returns (nil, ErrUnknownKey) when no well-formed
// candidate existed, else (nil, helpers.ErrKeyOutsideWindow) when every candidate was out of window
// or revoked.
func ActiveEd25519KeyScreened(
	directory *forav1.WBAFile,
	now time.Time,
	revoked func(thumbprint string) bool,
	opts ...ActiveKeyScanOptions,
) (ed25519.PublicKey, error) {
	pub, _, err := selectActiveEd25519Key(directory, now, revoked, opts...)
	return pub, err
}

// ActiveEd25519KeyWithExpiryScreened is ActiveEd25519KeyWithExpiry made
// REVOCATION-AWARE (see ActiveEd25519KeyScreened): the same document-order
// selection, plus a skip of any key whose RFC 7638 thumbprint `revoked` reports
// true, returned with the selected key's not_after for cache-TTL clamping. This is
// the selector CachedOfferKeyResolver composes so a cached offer-signing key is
// both window-active AND not revoked. `revoked` is REQUIRED (see the screened plain
// face). Returns the same (ErrUnknownKey / helpers.ErrKeyOutsideWindow) not-found sentinels when no
// examined, non-revoked key qualifies.
func ActiveEd25519KeyWithExpiryScreened(
	directory *forav1.WBAFile,
	now time.Time,
	revoked func(thumbprint string) bool,
	opts ...ActiveKeyScanOptions,
) (ed25519.PublicKey, time.Time, error) {
	return selectActiveEd25519Key(directory, now, revoked, opts...)
}

// selectActiveEd25519Key is the shared selector behind all four active-key faces:
// the FIRST window-active, well-formed OKP/Ed25519, non-revoked key in document
// order (UNBOUNDED by default; ActiveKeyScanOptions.MaxScan caps it), returned with
// its not_after, read by the same window parse (wbaKeyWindow) wbaKeyActiveAt uses, so
// the faces never disagree on the selected key. `revoked` nil disables
// revocation screening (the bare faces); non-nil skips any key whose RFC 7638
// thumbprint it reports true (the screened faces).
//
// A nil directory yields ErrUnknownKey, never a panic. Well-formedness (kty/crv/x)
// is checked BEFORE the window so the not-found sentinel can distinguish "no
// candidate" (ErrUnknownKey) from "a candidate existed but none was selectable"
// (helpers.ErrKeyOutsideWindow) — mirroring WBAKeyResolver.Resolve's ErrUnknownKey/helpers.ErrKeyOutsideWindow
// split. Reordering the two checks does NOT change WHICH key is selected (a selected
// key must pass both regardless of order), so byte-parity with py/ts holds.
func selectActiveEd25519Key(
	directory *forav1.WBAFile,
	now time.Time,
	revoked func(thumbprint string) bool,
	opts ...ActiveKeyScanOptions,
) (ed25519.PublicKey, time.Time, error) {
	var opt ActiveKeyScanOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	if directory == nil {
		return nil, time.Time{}, fmt.Errorf("%w: no active key in directory", helpers.ErrUnknownKey)
	}
	keys := directory.GetKeys()
	scan, bounded := activeKeyScanBound(opt, len(keys))
	sawCandidate := false
	for _, k := range keys[:scan] {
		pub, notAfter, candidate, selected := classifyActiveKey(k, now, revoked)
		sawCandidate = sawCandidate || candidate
		if selected {
			return pub, notAfter, nil
		}
	}
	// Bounded-scan exhaustion signal: a positive explicit bound was exhausted while
	// the directory held MORE keys than the bound, so a valid key beyond the cap is
	// unreachable. Log it rather than let a bounded miss masquerade as a genuine "no
	// active key" — the DoS-by-padding footgun the unbounded default now avoids. The
	// unbounded default never reaches here with keys left unexamined.
	if bounded && *opt.MaxScan > 0 && *opt.MaxScan < len(keys) {
		activeKeyScanLogger(opt).Warn(
			"active-key scan hit explicit max_scan bound without selecting a key; a valid key beyond the cap is unreachable",
			"max_scan", *opt.MaxScan, "total_keys", len(keys))
	}
	if sawCandidate {
		// A well-formed key existed but none was selectable (all out of window / all
		// revoked): the "expired" sentinel, matching Resolve's out-of-window verdict.
		return nil, time.Time{}, fmt.Errorf("%w: no active key in directory", helpers.ErrKeyOutsideWindow)
	}
	// No well-formed candidate at all (empty / nil / all-malformed / bound scanned
	// none): the "unknown" sentinel, matching Resolve's no-such-key verdict.
	return nil, time.Time{}, fmt.Errorf("%w: no active key in directory", helpers.ErrUnknownKey)
}

// activeKeyScanBound is how many of total keys the scan reads, and whether the caller bound
// it. The unbounded default scans every key; a negative bound scans none (clamp), matching py
// max(0,n) / ts Math.max(0,n).
func activeKeyScanBound(opt ActiveKeyScanOptions, total int) (scan int, bounded bool) {
	if opt.MaxScan == nil {
		return total, false
	}
	return min(max(*opt.MaxScan, 0), total), true
}

// classifyActiveKey judges one key of the scan. candidate is whether it is a well-formed
// OKP/Ed25519 key, in or out of its window; selected is whether it is also window-active
// and, when revoked is non-nil, not revoked, in which case pub and notAfter are the answer.
func classifyActiveKey(
	k *forav1.JsonWebKey, now time.Time, revoked func(thumbprint string) bool,
) (pub ed25519.PublicKey, notAfter time.Time, candidate, selected bool) {
	pub, err := wbaPublicKey(k)
	if err != nil {
		return nil, time.Time{}, false, false // malformed, wrong key type or low order — not a candidate
	}
	notBefore, notAfter, ok := wbaKeyWindow(k)
	if !ok || !inWindow(notBefore, notAfter, now) {
		return nil, time.Time{}, true, false // a candidate, but outside its validity window
	}
	// Revocation screen (verification-path callers): skip a window-active key
	// whose thumbprint is revoked, so an emergency-revoked key still listed in a
	// CDN-cached directory is never selected. Thumbprint via helpers.Thumbprint
	// (RFC 7638) — the SAME keying WBAKeyResolver.Resolve uses. A key whose
	// thumbprint cannot be computed cannot be proven un-revoked, so it is skipped.
	if revoked != nil {
		tp, err := helpers.Thumbprint(pub)
		if err != nil || revoked(tp) {
			return nil, time.Time{}, true, false
		}
	}
	return pub, notAfter, true, true
}

// activeKeyScanLogger resolves the logger for the bounded-exhaustion warning,
// defaulting to slog.Default() when the caller injected none.
func activeKeyScanLogger(opt ActiveKeyScanOptions) *slog.Logger {
	if opt.Logger != nil {
		return opt.Logger
	}
	return slog.Default()
}

// wbaKeyActiveAt reports whether now falls inside k's [not_before, not_after)
// half-open validity window. A missing or unparseable bound makes the key
// inactive — validity must be explicit.
func wbaKeyActiveAt(k *forav1.JsonWebKey, now time.Time) bool {
	notBefore, notAfter, ok := wbaKeyWindow(k)
	return ok && inWindow(notBefore, notAfter, now)
}

// inWindow reports whether now falls inside the half-open window [notBefore, notAfter).
func inWindow(notBefore, notAfter, now time.Time) bool {
	return !now.Before(notBefore) && now.Before(notAfter)
}

// wbaKeyWindow is k's [not_before, not_after) validity window, and false when either
// bound is missing or does not parse as RFC 3339.
func wbaKeyWindow(k *forav1.JsonWebKey) (notBefore, notAfter time.Time, ok bool) {
	notBefore, err := time.Parse(time.RFC3339, k.GetNotBefore())
	if err != nil {
		return time.Time{}, time.Time{}, false
	}
	notAfter, err = time.Parse(time.RFC3339, k.GetNotAfter())
	if err != nil {
		return time.Time{}, time.Time{}, false
	}
	return notBefore, notAfter, true
}

// ActiveKey returns a key of host's WBA directory that verifies now, under the rules
// Resolve applies: the first key in document order that is Ed25519 and not of low
// order, inside its validity window at the resolver's clock, and not on the
// directory's revocation list, with its not_after. The directory is read from host's
// https origin as Key reads it, and a revocation_url it names must sit on that origin
// and have been read. A directory that lists a well-formed Ed25519 key, none of which
// is inside its window and unrevoked, is helpers.ErrKeyOutsideWindow; one that lists no
// usable Ed25519 key (none, another type, a malformed or a low-order one) is
// ErrUnknownKey. A directory that cannot be read, or whose revocation was never
// evaluated, is that discovery failure.
func (r *WBAKeyResolver) ActiveKey(ctx context.Context, host helpers.Host) (ed25519.PublicKey, time.Time, error) {
	if host.IsZero() {
		return nil, time.Time{}, fmt.Errorf("%w: no host", helpers.ErrUnknownKey)
	}
	name := host.String()
	f, err := r.wbaFile(ctx, host.Origin(), name)
	if err != nil {
		return nil, time.Time{}, err
	}
	if err := r.book.admit(name, f); err != nil {
		return nil, time.Time{}, err
	}
	return selectActiveEd25519Key(f, r.now(), func(thumbprint string) bool { return r.book.isRevoked(name, thumbprint) })
}
