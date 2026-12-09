package resolvers_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// TestWBAKeyResolver_Revoked verifies the revocation-set-membership accessor:
// after the snapshot is primed, Revoked reports true for a thumbprint present in
// the directory's own revocation list even when the directory never listed it
// (directory-absent-but-revoked), false for a directory-listed key that is not
// revoked, and false for a thumbprint unknown to both. The accessor is
// INDEPENDENT of directory membership — it is the fail-closed hook a composite
// resolver uses to reject a static-bootstrap copy of a key its owner has revoked.
func TestWBAKeyResolver_Revoked(t *testing.T) {
	presentPriv, presentJWK := newSigningKey("present.v1", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(1000*time.Hour))
	tpPresent := mustThumbprint(t, presentPriv.Public().(ed25519.PublicKey))
	absentPriv, _ := newSigningKey("absent-revoked.v1", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(1000*time.Hour))
	tpAbsentRevoked := mustThumbprint(t, absentPriv.Public().(ed25519.PublicKey))
	unknownPriv, _ := newSigningKey("unknown.v1", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(1000*time.Hour))
	tpUnknown := mustThumbprint(t, unknownPriv.Public().(ed25519.PublicKey))

	origin := stack.NewOrigin(t, harness.OnPort443())
	// The directory lists only the present key; the revocation snapshot revokes
	// the directory-ABSENT thumbprint.
	origin.Directory(marshalWBAWithRevocation(presentJWK, origin.RevocationURL()))
	origin.Revocations(marshalRevocation(wbaAnchor, tpAbsentRevoked))

	ctx := helpers.WithSignatureAgent(context.Background(), origin.URL)
	r := wbaResolver(origin.Trust)

	// Before any fetch the snapshot is unavailable → membership is false.
	if r.Revoked(tpAbsentRevoked, origin.URL) {
		t.Fatal("Revoked before priming must be false (no snapshot)")
	}
	// Prime the snapshot by resolving the directory-present key.
	if _, err := r.Resolve(ctx, tpPresent); err != nil {
		t.Fatalf("prime resolve: %v", err)
	}

	if !r.Revoked(tpAbsentRevoked, origin.URL) {
		t.Fatal("directory-absent-but-revoked thumbprint must report Revoked=true")
	}
	if !r.Revoked(tpAbsentRevoked, strings.TrimPrefix(origin.URL, "https://")) {
		t.Fatal("the bare-host spelling of the directory must name the same list")
	}
	if r.Revoked(tpPresent, origin.URL) {
		t.Fatal("directory-present, not-revoked thumbprint must report Revoked=false")
	}
	if r.Revoked(tpUnknown, origin.URL) {
		t.Fatal("thumbprint unknown to directory and revocation must report Revoked=false")
	}
	if r.Revoked("", origin.URL) {
		t.Fatal("empty keyID must report Revoked=false")
	}
	if r.Revoked(tpAbsentRevoked, "") {
		t.Fatal("an empty directory must report Revoked=false")
	}
	if r.Revoked(tpAbsentRevoked, "data:application/json,{}") {
		t.Fatal("a reference that names no fetchable directory must report Revoked=false")
	}
}

// TestWBAKeyResolver_RevokedIsScopedToItsDirectory pins that a revocation list
// answers only for its own directory's keys. Directory B lists no key and its list
// names directory A's key — exactly what a party could publish to revoke another
// party's key. Once B's list has loaded, A's key must still resolve against A and
// must not be reported revoked for A; it is a member of B's list only.
func TestWBAKeyResolver_RevokedIsScopedToItsDirectory(t *testing.T) {
	window := func(seed string) (ed25519.PrivateKey, *forav1.JsonWebKey) {
		return newSigningKey(seed, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(1000*time.Hour))
	}
	aPriv, aJWK := window("present.v1")
	tpA := mustThumbprint(t, aPriv.Public().(ed25519.PublicKey))
	absentPriv, _ := window("absent-revoked.v1")
	tpAbsent := mustThumbprint(t, absentPriv.Public().(ed25519.PublicKey))
	unknownPriv, _ := window("unknown.v1")
	tpUnknown := mustThumbprint(t, unknownPriv.Public().(ed25519.PublicKey))

	originA := stack.NewOrigin(t, harness.OnPort443())
	originA.Directory(marshalWBAWithRevocation(aJWK, originA.RevocationURL()))
	originA.Revocations(marshalRevocation(wbaAnchor, tpAbsent))

	originB := stack.NewOrigin(t, harness.Named("exchange"), harness.OnPort443())
	revB := originB.RevocationURL()
	rawB := harness.ProtoJSON(&forav1.WBAFile{RevocationUrl: &revB})
	originB.Directory(rawB)
	originB.Revocations(marshalRevocation(wbaAnchor, tpA))

	// One test CA signs every peer of the run, so one trust parameter covers both
	// origins.
	r := wbaResolver(originA.Trust)
	// Loading B's list: the keyless directory resolves no key, but its list loads.
	if _, err := r.Resolve(
		helpers.WithSignatureAgent(context.Background(), originB.URL),
		tpUnknown,
	); !errors.Is(
		err,
		resolvers.ErrUnknownKey,
	) {
		t.Fatalf("resolve against keyless B: want ErrUnknownKey, got %v", err)
	}
	if _, err := r.Resolve(helpers.WithSignatureAgent(context.Background(), originA.URL), tpA); err != nil {
		t.Fatalf("A's key must resolve against A although B's list names it: %v", err)
	}

	if r.Revoked(tpA, originA.URL) {
		t.Fatal("B's list must never revoke A's key")
	}
	if !r.Revoked(tpA, originB.URL) {
		t.Fatal("membership in B's own list must still answer for B")
	}
	if r.Revoked(tpAbsent, originB.URL) {
		t.Fatal("A's list must never answer for B")
	}
	if !r.Revoked(tpAbsent, originA.URL) {
		t.Fatal("A's own list must still answer for A")
	}
}
