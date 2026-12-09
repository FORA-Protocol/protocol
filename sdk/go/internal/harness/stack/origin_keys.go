package stack

import (
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// The key documents an Origin serves beside its manifest: a Web Bot Auth key directory,
// an issuer's entitlement key directory, and the key revocation list either names. Profile 1.1 keeps that list on the
// directory's origin, so an Origin that serves a directory with a list is started with
// harness.OnPort443.

// RevocationPath is the path an Origin serves its key revocation list at.
const RevocationPath = "/.well-known/fora-key-revocations.json"

// Directory serves doc as the origin's Web Bot Auth key directory, at
// resolvers.WBADirectoryPath, and counts each fetch (DirectoryHits). doc is what
// EntitlementKeys takes. Directory adds no response signature of its own: a document
// value is served unsigned under the directory's media type,
// resolvers.WBADirectoryMediaType, and an harness.Answer is served as given, a signed
// response (DirectoryAnswer) included.
func (o *Origin) Directory(doc any) {
	o.serveDocument(resolvers.WBADirectoryPath, doc, resolvers.WBADirectoryMediaType, &o.directoryHits)
}

// DirectoryHits returns how many times the Web Bot Auth key directory was fetched.
func (o *Origin) DirectoryHits() int64 { return o.directoryHits.Load() }

// EntitlementKeys serves doc as the origin's entitlement key directory, at
// resolvers.EntitlementKeyDirectoryPath, and counts each fetch (EntitlementKeyHits). doc
// is what Manifest takes, or the directory's bytes; a document value is served under the
// profile's media type, resolvers.EntitlementKeyDirectoryMediaType, and an
// harness.Answer serves another media type, a status or a redirect.
func (o *Origin) EntitlementKeys(doc any) {
	o.serveDocument(resolvers.EntitlementKeyDirectoryPath, doc, resolvers.EntitlementKeyDirectoryMediaType,
		&o.entitlementKeyHits)
}

// ListEntitlementKeys serves the entitlement key directory that lists keys and names the
// origin's own revocation list (RevocationURL).
func (o *Origin) ListEntitlementKeys(keys ...*forav1.JsonWebKey) {
	o.EntitlementKeys(EntitlementKeyDirectory(o.RevocationURL(), keys...))
}

// EntitlementKeyHits returns how many times the entitlement key directory was fetched.
func (o *Origin) EntitlementKeyHits() int64 { return o.entitlementKeyHits.Load() }

// Revocations serves doc, as EntitlementKeys takes it, as the origin's key revocation
// list at RevocationPath, a document value under application/json, and counts each fetch
// (RevocationHits).
func (o *Origin) Revocations(doc any) {
	o.serveDocument(RevocationPath, doc, jsonMediaType, &o.revocationHits)
}

// RevocationHits returns how many times the revocation list was fetched.
func (o *Origin) RevocationHits() int64 { return o.revocationHits.Load() }

// RevocationURL is the URL of the origin's revocation list.
func (o *Origin) RevocationURL() string { return o.URLFor(RevocationPath) }

// EntitlementKeyDirectory is the entitlement key directory that lists keys and names
// revocationURL, or no revocation list when revocationURL is empty.
func EntitlementKeyDirectory(revocationURL string, keys ...*forav1.JsonWebKey) *forav1.EntitlementKeyDirectory {
	return &forav1.EntitlementKeyDirectory{Keys: keys, RevocationUrl: revocationURL}
}

// RevocationList is the key revocation list as of asOf that names the key ids revoked.
func RevocationList(asOf time.Time, revoked ...string) *forav1.KeyRevocationList {
	return &forav1.KeyRevocationList{AsOf: timestamppb.New(asOf.UTC()), Revoked: revoked}
}

// EntitlementKey is k as an entitlement key directory lists it: kid its RFC 7638
// thumbprint (Thumbprint), valid over [notBefore, notAfter).
func EntitlementKey(tb testing.TB, k harness.KeyPair, notBefore, notAfter time.Time) *forav1.JsonWebKey {
	tb.Helper()
	jwk := harness.JWK(k.Public, notBefore, notAfter)
	kid := Thumbprint(tb, k)
	jwk.Kid = &kid
	return jwk
}
