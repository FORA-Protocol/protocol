package resolvers_test

// The cases of the active-Ed25519-key corpus, by edge: document order, the base64
// forms of x, the JWK alg the selector does not read, the timestamp forms of the
// bounds, the scan bound, and revocation. Each case names the index the oracle
// must select; buildScreenedVector refuses a case where the oracle disagrees.

import (
	"encoding/base64"
	"fmt"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

func buildBasicVectors(t *testing.T) []activeKeyVector {
	t.Helper()
	return []activeKeyVector{
		buildVector(t, "selects-first-active", "two active keys: the first in document order wins", nil,
			[]kb{activeKB("a1"), activeKB("a2")}, 0),
		buildVector(t, "skips-retired-then-active", "a retired key ahead of the active one is skipped", nil,
			[]kb{expiredKB("dead"), activeKB("live")}, 1),
		buildVector(t, "skips-future-then-active", "a not-yet-valid key ahead of the active one is skipped", nil,
			[]kb{futureKB("early"), activeKB("live")}, 1),
		buildVector(t, "empty-directory-none", "an empty directory selects nothing", nil,
			[]kb{}, -1),
		buildVector(t, "all-inactive-none", "a directory of only retired/future keys selects nothing", nil,
			[]kb{expiredKB("x"), futureKB("y")}, -1),
	}
}

func buildBase64Vectors(t *testing.T) []activeKeyVector {
	t.Helper()
	return []activeKeyVector{
		buildVector(t, "valid-unpadded-x-selected", "a valid unpadded-urlsafe x decodes and is selected", nil,
			[]kb{activeKB("valid")}, 0),
		buildVector(
			t,
			"standard-alphabet-x-then-valid",
			"an active key with a STANDARD-alphabet x (+//) is skipped; the next valid key wins",
			nil,
			[]kb{stdAlphaKB(), activeKB("valid")},
			1,
		),
		buildVector(
			t,
			"standard-alphabet-x-only-none",
			"the only key has a STANDARD-alphabet x; Go rejects it → none (py/ts once selected it)",
			nil,
			[]kb{stdAlphaKB()},
			-1,
		),
		buildVector(
			t,
			"padded-x-then-valid",
			"an active key with a '='-PADDED urlsafe x is skipped; the next valid key wins",
			nil,
			[]kb{paddedKB(), activeKB("valid")},
			1,
		),
		buildVector(
			t,
			"padded-x-only-none",
			"the only key has a '='-PADDED x; Go rejects it → none (py/ts once selected it)",
			nil,
			[]kb{paddedKB()},
			-1,
		),
		buildVector(t, "non-okp-then-valid", "a window-active non-OKP key is skipped; the next valid key wins", nil,
			[]kb{mutateActive("rsa", func(j *activeKeyJWK) { j.Kty = "RSA" }), activeKB("valid")}, 1),
		buildVector(
			t,
			"wrong-crv-then-valid",
			"a window-active non-Ed25519 key is skipped; the next valid key wins",
			nil,
			[]kb{mutateActive("p256", func(j *activeKeyJWK) { j.Crv = "P-256" }), activeKB("valid")},
			1,
		),
		buildVector(
			t,
			"wrong-length-x-then-valid",
			"a window-active key whose x decodes to 31 bytes is skipped",
			nil,
			[]kb{
				mutateActive(
					"short",
					func(j *activeKeyJWK) { j.X = base64.RawURLEncoding.EncodeToString(make([]byte, 31)) },
				),
				activeKB("valid"),
			},
			1,
		),
		buildVector(t, "undecodable-x-then-valid", "a window-active key whose x is not base64url is skipped", nil,
			[]kb{mutateActive("junk", func(j *activeKeyJWK) { j.X = "!!!!" }), activeKB("valid")}, 1),
		buildVector(
			t,
			"mixed-case-kty-crv-selected",
			"a window-active key with mixed-case kty/crv (oKp / ed25519) is ACCEPTED and selected — "+
				"case-insensitive kty/crv is a deliberate lenient SDK convention (RFC 7517/8037 specify "+
				"exact-case OKP / Ed25519); all three SDKs accept it identically",
			nil,
			[]kb{mutateActiveSelectable("mixedcase", func(j *activeKeyJWK) { j.Kty = "oKp"; j.Crv = "ed25519" })},
			0,
		),
	}
}

// buildJWKAlgVectors pins that a key is selected without reading its JWK alg
// member: the JOSE name "EdDSA" (WG-01 §5.5.1: "A JWK alg member, when present,
// follows Section 4.4 of [JWK]"), the HTTP Message Signatures name "ed25519" that
// directories written to WG-00 carry, and no alg at all are each selected.
func buildJWKAlgVectors(t *testing.T) []activeKeyVector {
	t.Helper()
	withAlg := func(seed, alg string) kb {
		return mutateActiveSelectable(seed, func(j *activeKeyJWK) { j.Alg = alg })
	}
	out := []activeKeyVector{
		buildVector(t, "jwk-alg-eddsa-selected", "a key whose JWK alg is the JOSE name EdDSA is selected", nil,
			[]kb{withAlg("alg-eddsa", "EdDSA")}, 0),
		buildVector(t, "jwk-alg-ed25519-selected",
			"a key whose JWK alg is ed25519, the WG-00 wording, is selected: the selector does not read alg", nil,
			[]kb{withAlg("alg-ed25519", "ed25519")}, 0),
		buildVector(t, "jwk-alg-absent-selected", "a key with no JWK alg is selected", nil,
			[]kb{withAlg("alg-absent", "")}, 0),
	}
	for i := range out {
		out[i].Outcome = vectorio.Outcome("")
	}
	return out
}

// buildTimestampVectors pins the bounds that are not RFC 3339 timestamps, and the
// edges of the half-open window.
func buildTimestampVectors(t *testing.T) []activeKeyVector {
	t.Helper()
	nbEqNow := withBounds(activeKB("nbnow"), rfc(wbaAnchor), rfc(wbaAnchor.Add(time.Hour)), true)
	naEqNow := withBounds(activeKB("nanow"), rfc(wbaAnchor.Add(-time.Hour)), rfc(wbaAnchor), false)
	return append(buildUnusableBoundVectors(t), []activeKeyVector{
		buildVector(
			t,
			"boundary-not-before-equals-now",
			"not_before==now is INSIDE the half-open window → selected",
			nil,
			[]kb{nbEqNow},
			0,
		),
		buildVector(
			t,
			"boundary-not-after-equals-now-none",
			"not_after==now is OUTSIDE the half-open window → none",
			nil,
			[]kb{naEqNow},
			-1,
		),
		buildVector(
			t,
			"boundary-not-after-equals-now-then-valid",
			"a not_after==now key is inactive; the next valid key wins",
			nil,
			[]kb{naEqNow, activeKB("valid")},
			1,
		),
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
//
// The rows whose next key is selected state their outcome, accepted. The rows that
// select nothing state none, because the selector reports no reason for that.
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
			{"not-before", f.notBefore, rfc(wbaAnchor.Add(time.Hour))},
			{"not-after", rfc(wbaAnchor.Add(-time.Hour)), f.notAfter},
		}
		for _, b := range bounds {
			label := f.label + "-" + b.name
			key := withBounds(activeKB(label), b.notBefore, b.notAfter, false)
			skipped := buildVector(t, label+"-then-valid",
				fmt.Sprintf("a key whose %s is %s is inactive; the next valid key wins", b.name, f.what),
				nil, []kb{key, activeKB("valid")}, 1)
			skipped.Outcome = vectorio.Accepted
			out = append(out, skipped)
			if f.onlyKeyRow {
				out = append(out, buildVector(t, label+"-only-none",
					fmt.Sprintf("the only key's %s is %s → none", b.name, f.what), nil, []kb{key}, -1))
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
		buildVector(
			t,
			"winner-at-index-10-selected-unbounded",
			"with the cap dropped, a valid key at index 10 (the 11th) is reachable by DEFAULT → selected; "+
				"the old cap-of-10 would have hidden it",
			nil,
			winnerAt10,
			10,
		),
		buildVector(t, "winner-reached-with-explicit-bound",
			"an explicit max_scan of 11 examines index 10 → selected", intp(11),
			winnerAt10, 10),
		buildVector(
			t,
			"explicit-bound-exhausted-none",
			"an explicit max_scan of 10 is exhausted over the 10 expired fillers before the index-10 key → none; "+
				"the exhaustion is logged (a valid key beyond the cap is unreachable), asserted per-language",
			intp(10),
			winnerAt10,
			-1,
		),
		buildVector(
			t,
			"negative-bound-scans-none",
			"a negative max_scan clamps to zero (scan none) → none even though an active key is present "+
				"(parity: py max(0,n) / ts Math.max(0,n) / Go clamp-to-zero)",
			intp(-1),
			[]kb{activeKB("present-but-unscanned")},
			-1,
		),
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
		buildScreenedVector(
			t,
			"revoked-active-key-skipped-then-next",
			"a window-active key whose thumbprint is in the revoked set is skipped; the next active non-revoked key wins",
			nil,
			[]kb{r1, r2},
			revokedThumbprints(t, r1),
			1,
		),
		buildScreenedVector(t, "revoked-only-active-key-none",
			"the only window-active key is revoked → none qualifies",
			nil, []kb{solo}, revokedThumbprints(t, solo), -1),
	}
}
