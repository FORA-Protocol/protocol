package resolvers_test

// The cases of the active-Ed25519-key corpus, by edge: document order, the base64
// forms of x, the JWK alg values the selector reads, the timestamp forms of the
// bounds, the scan bound, and revocation. Each case names the index the oracle
// must select; buildVector refuses a case where the oracle disagrees.

import (
	"encoding/base64"
	"fmt"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

func buildBasicVectors(t *testing.T) []activeKeyVector {
	t.Helper()
	return []activeKeyVector{
		buildVector(t, activeKeyCase{
			label: "selects-first-active",
			note:  "two active keys: the first in document order wins",
			keys:  []kb{activeKB("a1"), activeKB("a2")},
			want:  0,
		}),
		buildVector(t, activeKeyCase{
			label: "skips-retired-then-active",
			note:  "a retired key ahead of the active one is skipped",
			keys:  []kb{expiredKB("dead"), activeKB("live")},
			want:  1,
		}),
		buildVector(t, activeKeyCase{
			label: "skips-future-then-active",
			note:  "a not-yet-valid key ahead of the active one is skipped",
			keys:  []kb{futureKB("early"), activeKB("live")},
			want:  1,
		}),
		buildVector(t, activeKeyCase{
			label: "empty-directory-none",
			note:  "an empty directory selects nothing",
			keys:  []kb{},
			want:  -1,
		}),
		buildVector(t, activeKeyCase{
			label: "all-inactive-none",
			note:  "a directory of only retired/future keys selects nothing",
			keys:  []kb{expiredKB("x"), futureKB("y")},
			want:  -1,
		}),
	}
}

func buildBase64Vectors(t *testing.T) []activeKeyVector {
	t.Helper()
	return []activeKeyVector{
		buildVector(t, activeKeyCase{
			label: "valid-unpadded-x-selected",
			note:  "a valid unpadded-urlsafe x decodes and is selected",
			keys:  []kb{activeKB("valid")},
			want:  0,
		}),
		buildVector(t, activeKeyCase{
			label: "standard-alphabet-x-then-valid",
			note:  "an active key with a STANDARD-alphabet x (+//) is skipped; the next valid key wins",
			keys:  []kb{stdAlphaKB(), activeKB("valid")},
			want:  1,
		}),
		buildVector(t, activeKeyCase{
			label: "standard-alphabet-x-only-none",
			note:  "the only key has a STANDARD-alphabet x; Go rejects it → none (py/ts once selected it)",
			keys:  []kb{stdAlphaKB()},
			want:  -1,
		}),
		buildVector(t, activeKeyCase{
			label: "padded-x-then-valid",
			note:  "an active key with a '='-PADDED urlsafe x is skipped; the next valid key wins",
			keys:  []kb{paddedKB(), activeKB("valid")},
			want:  1,
		}),
		buildVector(t, activeKeyCase{
			label: "padded-x-only-none",
			note:  "the only key has a '='-PADDED x; Go rejects it → none (py/ts once selected it)",
			keys:  []kb{paddedKB()},
			want:  -1,
		}),
		buildVector(t, activeKeyCase{
			label: "non-okp-then-valid",
			note:  "a window-active non-OKP key is skipped; the next valid key wins",
			keys:  []kb{mutateActive("rsa", func(j *activeKeyJWK) { j.Kty = "RSA" }), activeKB("valid")},
			want:  1,
		}),
		buildVector(t, activeKeyCase{
			label: "wrong-crv-then-valid",
			note:  "a window-active non-Ed25519 key is skipped; the next valid key wins",
			keys:  []kb{mutateActive("p256", func(j *activeKeyJWK) { j.Crv = "P-256" }), activeKB("valid")},
			want:  1,
		}),
		buildVector(t, activeKeyCase{
			label: "wrong-length-x-then-valid",
			note:  "a window-active key whose x decodes to 31 bytes is skipped",
			keys: []kb{
				mutateActive(
					"short",
					func(j *activeKeyJWK) { j.X = base64.RawURLEncoding.EncodeToString(make([]byte, 31)) },
				),
				activeKB("valid"),
			},
			want: 1,
		}),
		buildVector(t, activeKeyCase{
			label: "undecodable-x-then-valid",
			note:  "a window-active key whose x is not base64url is skipped",
			keys:  []kb{mutateActive("junk", func(j *activeKeyJWK) { j.X = "!!!!" }), activeKB("valid")},
			want:  1,
		}),
		buildVector(t, activeKeyCase{
			label: "mixed-case-kty-crv-selected",
			note: "a window-active key with mixed-case kty/crv (oKp / ed25519) is ACCEPTED and selected — " +
				"case-insensitive kty/crv is a deliberate lenient SDK convention (RFC 7517/8037 specify " +
				"exact-case OKP / Ed25519); all three SDKs accept it identically",
			keys: []kb{mutateActiveSelectable("mixedcase", func(j *activeKeyJWK) { j.Kty = "oKp"; j.Crv = "ed25519" })},
			want: 0,
		}),
	}
}

// jwkAlgCases is each JWK alg value that names Ed25519, with its corpus row: the JOSE
// names "EdDSA" (RFC 8037; WG-01 §5.5.1: "A JWK alg member, when present, follows
// Section 4.4 of [JWK]") and "Ed25519" (RFC 9864) in any letter case, "ed25519"
// included, the HTTP Message Signatures name that directories written to WG-00 carry,
// and no alg at all.
var jwkAlgCases = []struct{ label, seed, alg, note string }{
	{
		"jwk-alg-eddsa-selected", "alg-eddsa", "EdDSA",
		"a key whose JWK alg is the JOSE name EdDSA is selected",
	},
	{
		"jwk-alg-ed25519-selected", "alg-ed25519", "ed25519",
		"a key whose JWK alg is ed25519, the HTTP Message Signatures name WG-00 directories carry, is selected",
	},
	{
		"jwk-alg-fully-specified-ed25519-selected", "alg-fully-specified", "Ed25519",
		"a key whose JWK alg is Ed25519, the fully specified JOSE name of RFC 9864, is selected",
	},
	{
		"jwk-alg-absent-selected", "alg-absent", "",
		"a key with no JWK alg is selected",
	},
	{
		"jwk-alg-uppercase-eddsa-selected", "alg-uppercase-eddsa", "EDDSA",
		"a key whose JWK alg is EDDSA is selected: the letter case of EdDSA is ignored",
	},
	{
		"jwk-alg-lowercase-eddsa-selected", "alg-lowercase-eddsa", "eddsa",
		"a key whose JWK alg is eddsa is selected: the letter case of EdDSA is ignored",
	},
	{
		"jwk-alg-uppercase-ed25519-selected", "alg-uppercase-ed25519", "ED25519",
		"a key whose JWK alg is ED25519 is selected: the letter case of Ed25519 is ignored",
	},
}

// buildJWKAlgVectors pins that a key with each alg of jwkAlgCases is selected. A key
// whose alg names another algorithm is skipped, but it has no row yet: each row records
// the index the selector picks and is always "accepted", so a row whose skipped key comes
// first can hold no outcome of a Python or TypeScript selector that does not read alg
// yet, and those selectors cannot list it as pending. The Go selectors are held to the
// skip by wbakeyresolver_alg_test.go.
func buildJWKAlgVectors(t *testing.T) []activeKeyVector {
	t.Helper()
	out := make([]activeKeyVector, 0, len(jwkAlgCases))
	for _, c := range jwkAlgCases {
		key := mutateActiveSelectable(c.seed, func(j *activeKeyJWK) { j.Alg = c.alg })
		out = append(out, buildVector(t, activeKeyCase{label: c.label, note: c.note, keys: []kb{key}, want: 0}))
	}
	return out
}

// buildTimestampVectors pins the bounds that are not RFC 3339 timestamps, and the
// edges of the half-open window.
func buildTimestampVectors(t *testing.T) []activeKeyVector {
	t.Helper()
	nbEqNow := withBounds(activeKB("nbnow"), harness.Instant(wbaAnchor), harness.Instant(wbaAnchor.Add(time.Hour)), true)
	naEqNow := withBounds(activeKB("nanow"), harness.Instant(wbaAnchor.Add(-time.Hour)), harness.Instant(wbaAnchor), false)
	return append(buildUnusableBoundVectors(t), []activeKeyVector{
		buildVector(t, activeKeyCase{
			label: "boundary-not-before-equals-now",
			note:  "not_before==now is INSIDE the half-open window → selected",
			keys:  []kb{nbEqNow},
			want:  0,
		}),
		buildVector(t, activeKeyCase{
			label: "boundary-not-after-equals-now-none",
			note:  "not_after==now is OUTSIDE the half-open window → none",
			keys:  []kb{naEqNow},
			want:  -1,
		}),
		buildVector(t, activeKeyCase{
			label: "boundary-not-after-equals-now-then-valid",
			note:  "a not_after==now key is inactive; the next valid key wins",
			keys:  []kb{naEqNow, activeKB("valid")},
			want:  1,
		}),
	}...)
}

// buildUnusableBoundVectors gives each bound form that is not an RFC 3339 timestamp
// one row per bound: the key carries that form in one bound and an RFC 3339 timestamp
// in the other. "A key that lacks either bound, or whose bound is not an RFC 3339
// timestamp, is never valid" makes each bound its own condition, so a row whose key
// had both bounds unusable would pass a port that checks only one of them. Read
// leniently, each form leaves now inside the key's window (an offset-less time read
// as UTC, a date read as its midnight, an empty bound read as no limit), so the one
// unusable bound is the row's one fault.
func buildUnusableBoundVectors(t *testing.T) []activeKeyVector {
	t.Helper()
	forms := []struct {
		label, what, notBefore, notAfter string
		onlyKeyRow                       bool
	}{
		{"offset-less", "an offset-less (naive) time", "2026-05-01T11:00:00", "2026-05-01T13:00:00", true},
		{"date-only", "a date with no time", "2026-05-01", "2026-05-02", true},
		{"empty", "empty", "", "", false},
	}
	var out []activeKeyVector
	for _, f := range forms {
		bounds := []struct{ name, notBefore, notAfter string }{
			{"not-before", f.notBefore, harness.Instant(wbaAnchor.Add(time.Hour))},
			{"not-after", harness.Instant(wbaAnchor.Add(-time.Hour)), f.notAfter},
		}
		for _, b := range bounds {
			label := f.label + "-" + b.name
			key := withBounds(activeKB(label), b.notBefore, b.notAfter, false)
			out = append(out, buildVector(t, activeKeyCase{
				label: label + "-then-valid",
				note:  fmt.Sprintf("a key whose %s is %s is inactive; the next valid key wins", b.name, f.what),
				keys:  []kb{key, activeKB("valid")},
				want:  1,
			}))
			if f.onlyKeyRow {
				out = append(out, buildVector(t, activeKeyCase{
					label: label + "-only-none",
					note:  fmt.Sprintf("the only key's %s is %s → none", b.name, f.what),
					keys:  []kb{key},
					want:  -1,
				}))
			}
		}
	}
	return out
}

// buildScanVectors exercises the document-order scan bound now that the default is
// UNBOUNDED: a key the old cap-of-10 hid is reachable by default; an explicit bound
// caps the scan; an exhausted explicit bound returns none (and logs); a negative
// bound clamps to scan-none.
func buildScanVectors(t *testing.T) []activeKeyVector {
	t.Helper()
	fillers := func(n int) []kb {
		out := make([]kb, 0, n)
		for i := range n {
			out = append(out, expiredKB(fmt.Sprintf("filler-%d", i)))
		}
		return out
	}
	winnerAt10 := append(fillers(10), activeKB("target")) // 11 keys; the active key is at index 10
	return []activeKeyVector{
		buildVector(t, activeKeyCase{
			label: "winner-at-index-10-selected-unbounded",
			note: "with the cap dropped, a valid key at index 10 (the 11th) is reachable by DEFAULT → selected; " +
				"the old cap-of-10 would have hidden it",
			keys: winnerAt10,
			want: 10,
		}),
		buildVector(t, activeKeyCase{
			label:   "winner-reached-with-explicit-bound",
			note:    "an explicit max_scan of 11 examines index 10 → selected",
			maxScan: intp(11),
			keys:    winnerAt10,
			want:    10,
		}),
		buildVector(t, activeKeyCase{
			label: "explicit-bound-exhausted-none",
			note: "an explicit max_scan of 10 is exhausted over the 10 expired fillers before the index-10 key → none; " +
				"the exhaustion is logged (a valid key beyond the cap is unreachable), asserted per-language",
			maxScan: intp(10),
			keys:    winnerAt10,
			want:    -1,
		}),
		buildVector(t, activeKeyCase{
			label: "negative-bound-scans-none",
			note: "a negative max_scan clamps to zero (scan none) → none even though an active key is present " +
				"(parity: py max(0,n) / ts Math.max(0,n) / Go clamp-to-zero)",
			maxScan: intp(-1),
			keys:    []kb{activeKB("present-but-unscanned")},
			want:    -1,
		}),
	}
}

// buildRevocationVectors exercises the REVOCATION-AWARE selector: a window-active
// key whose thumbprint is revoked is skipped, and the next active non-revoked key
// (if any) wins. These are the vectors the bare selector CANNOT produce — they lock
// the screened faces the offer-key cache verification path depends on.
func buildRevocationVectors(t *testing.T) []activeKeyVector {
	t.Helper()
	r1 := activeKB("rev-1")
	r2 := activeKB("rev-2")
	solo := activeKB("rev-solo")
	return []activeKeyVector{
		buildVector(t, activeKeyCase{
			label: "revoked-active-key-skipped-then-next",
			note: "a window-active key whose thumbprint is in the revoked set is skipped; " +
				"the next active non-revoked key wins",
			keys:    []kb{r1, r2},
			revoked: revokedThumbprints(t, r1),
			want:    1,
		}),
		buildVector(t, activeKeyCase{
			label:   "revoked-only-active-key-none",
			note:    "the only window-active key is revoked → none qualifies",
			keys:    []kb{solo},
			revoked: revokedThumbprints(t, solo),
			want:    -1,
		}),
	}
}
