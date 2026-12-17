package resolvers

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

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

// wbaAlgSkipped returns the alg of the key in f whose RFC 7638 thumbprint is
// thumbprint but whose alg names another algorithm, and whether f lists one: the
// reason a key that is listed is still not found.
func wbaAlgSkipped(f *forav1.WBAFile, thumbprint string) (string, bool) {
	for _, k := range f.GetKeys() {
		if wbaKeyAlgReadable(k.GetAlg()) {
			continue
		}
		pub, err := wbaKeyMaterial(k)
		if err != nil {
			continue
		}
		if tp, err := helpers.Thumbprint(pub); err == nil && tp == thumbprint {
			return k.GetAlg(), true
		}
	}
	return "", false
}

// wbaPublicKey decodes k's Ed25519 public key: the one reader of a key-directory
// JWK, which every face that reads a directory's keys goes through. A key whose alg
// names an algorithm other than Ed25519 is not an Ed25519 key, as a key whose kty or
// crv is another is not (wbaKeyAlgReadable).
func wbaPublicKey(k *forav1.JsonWebKey) (ed25519.PublicKey, error) {
	pub, err := wbaKeyMaterial(k)
	if err != nil {
		return nil, err
	}
	if !wbaKeyAlgReadable(k.GetAlg()) {
		return nil, fmt.Errorf("resolvers: jwk alg %q names an algorithm other than Ed25519", k.GetAlg())
	}
	return pub, nil
}

// wbaKeyAlgReadable reports whether a key-directory JWK whose alg member is alg can
// be read as an Ed25519 key: an absent alg or an empty one, which proto JSON decodes
// alike, or "EdDSA" (RFC 8037) or "Ed25519" (the fully specified name of RFC 9864) in
// any letter case. That includes "ed25519", the HTTP Message Signatures name that
// directories written to WG-00 carry. WG-01 §5.5.1 has a JWK alg member follow RFC 7517
// §4.4, which makes it the algorithm the key is used with, and one key is used with one
// algorithm (RFC 8725 §3.1), so a key with any other alg is not read. The letter case is
// ignored, though RFC 7517 calls the value case-sensitive, because kty and crv already
// make the key Ed25519 and no letter case of these two names is another algorithm's.
//
// The value is lowercased and compared exactly. strings.EqualFold would also take U+017F,
// the long s, for an s, which lowercasing in Python and TypeScript does not, and the
// three SDKs have to read the same keys.
func wbaKeyAlgReadable(alg string) bool {
	switch strings.ToLower(alg) {
	case "", "eddsa", "ed25519":
		return true
	default:
		return false
	}
}

// wbaKeyMaterial decodes k's kty, crv and x as an Ed25519 public key, whatever its
// alg says. Explicit post-unmarshal field checks (kty/crv/x length) stand in for
// schema validation of the wire doc.
func wbaKeyMaterial(k *forav1.JsonWebKey) (ed25519.PublicKey, error) {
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
	return ed25519.PublicKey(raw), nil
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
// directory resolves the SAME key everywhere); a present x that base64url-decodes
// to exactly 32 bytes; and an alg that is absent, empty, or "EdDSA" or "Ed25519" in any
// letter case (a key with any other alg is not an Ed25519 key). Any key failing any check
// is skipped and iteration continues.
//
// SELECTION IS NOT NORMATIVE: the result is the first window-active key in document
// order, which is this SDK's deterministic tie-break — NOT "the current key". The
// protocol permits several simultaneously-active keys during overlap rotation and
// defines no "first", so callers must not read a normative meaning into the choice.
//
// By default the WHOLE directory is scanned; pass ActiveKeyScanOptions.MaxScan to
// bound it. It returns (nil, ErrUnknownKey) when NO well-formed candidate key exists
// in the scanned range (empty / nil / all-malformed / bound scans none), or
// (nil, ErrKeyExpired) when a well-formed candidate existed but none was selectable
// (all out of window / all revoked). The active-ed25519-key corpus holds the Python
// active_ed25519_key and TS activeEd25519Key selectors to this one byte for byte; it
// has no row for a key whose alg names another algorithm until they read alg.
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
// selection required it (wbaKeyActiveAt rejects a key whose window bounds do not
// parse). It returns the same (ErrUnknownKey / ErrKeyExpired) not-found sentinels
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
// candidate existed, else (nil, ErrKeyExpired) when every candidate was out of window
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
// face). Returns the same (ErrUnknownKey / ErrKeyExpired) not-found sentinels when no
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
// its not_after. It parses not_after with the SAME time.Parse(RFC3339) wbaKeyActiveAt
// used, so the faces never disagree on the selected key. `revoked` nil disables
// revocation screening (the bare faces); non-nil skips any key whose RFC 7638
// thumbprint it reports true (the screened faces).
//
// A nil directory yields ErrUnknownKey, never a panic. Well-formedness (kty/crv/x)
// is checked BEFORE the window so the not-found sentinel can distinguish "no
// candidate" (ErrUnknownKey) from "a candidate existed but none was selectable"
// (ErrKeyExpired) — mirroring WBAKeyResolver.Resolve's ErrUnknownKey/ErrKeyExpired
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
		return nil, time.Time{}, fmt.Errorf("%w: no active key in directory", ErrKeyExpired)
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
		return nil, time.Time{}, false, false // malformed / wrong key type — not a candidate
	}
	if !wbaKeyActiveAt(k, now) {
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
	// not_after is guaranteed parseable: wbaKeyActiveAt above rejects any key
	// whose window bounds do not parse, so the selected key always has one.
	notAfter, err = time.Parse(time.RFC3339, k.GetNotAfter())
	if err != nil { // unreachable: wbaKeyActiveAt required a parseable bound
		return nil, time.Time{}, true, false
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
	notBefore, err := time.Parse(time.RFC3339, k.GetNotBefore())
	if err != nil {
		return false
	}
	notAfter, err := time.Parse(time.RFC3339, k.GetNotAfter())
	if err != nil {
		return false
	}
	return !now.Before(notBefore) && now.Before(notAfter)
}

// wbaHostAnchored reports whether candidate is anchored to anchor — the same host
// and port, or a subdomain of that host on that port.
//
// The predicate itself is helpers.HostAnchored, which is the ONE place the rule is
// written; this wrapper exists for the two things that are local to WBA. It answers
// bool rather than (bool, error), because a directory that names an unparseable
// revocation_url is simply not anchored and its caller logs a skip. And it requires
// an ABSOLUTE reference: helpers.HostOf reads a schemeless value as https, which is
// right for an exchange domain but wrong here, where the scheme is the other half
// of the check and one branch below returns before reaching it.
func wbaHostAnchored(anchor, candidate string) bool {
	u, err := url.Parse(candidate)
	if err != nil || u.Host == "" {
		return false
	}
	anchored, err := helpers.HostAnchored(anchor, candidate)
	return err == nil && anchored
}

// wbaRevocationAnchored reports whether a directory's advertised revocation_url
// may be polled: same host (or a subdomain) AND the same scheme the directory
// itself was fetched over.
//
// The scheme half is not redundant with the host half. The value is chosen by the
// directory being polled, so a directory served over https may name a plaintext
// revocation_url on its OWN host — which satisfies any host-only anchoring. The
// poll then runs in the clear on every cadence, and an on-path answer carrying an
// empty list with a newer as_of wipes every revocation, because the monotonic
// guard is designed to accept a newer snapshot. Requiring the scheme to match
// means a directory cannot downgrade its own revocation channel.
//
// The guarded transport refuses that fetch too, so this is defence in depth
// rather than the only barrier — but a caller may inject an unguarded client, and
// a refusal decided here reads as a policy verdict in the log instead of a dial
// error. An empty base (a directory cached before this was threaded through)
// falls back to the host check alone rather than refusing every poll.
func wbaRevocationAnchored(base, anchorHost, candidate string) bool {
	if !wbaHostAnchored(anchorHost, candidate) {
		return false
	}
	if base == "" {
		return true
	}
	b, err := url.Parse(base)
	if err != nil {
		return false
	}
	c, err := url.Parse(candidate)
	if err != nil {
		return false
	}
	return strings.EqualFold(b.Scheme, c.Scheme)
}
