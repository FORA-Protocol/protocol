package stack

import (
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

// Issuer is an Origin that issues entitlements under profile 1.1. It holds a key, lists
// it in its entitlement key directory from an hour before its clock to two days after,
// and serves an empty revocation list as of its clock. It serves on port 443, where the
// profile keeps the list, so a test that starts one does not call t.Parallel.
type Issuer struct {
	*Origin
	// Iss is the issuer's host: the iss of what it mints.
	Iss helpers.Host
	// Key is the key the issuer signs with, and Listed that key as its directory
	// lists it.
	Key    harness.KeyPair
	Listed *forav1.JsonWebKey
	// Now is the issuer's clock, and [NotBefore, NotAfter) the window of every key
	// it lists.
	Now, NotBefore, NotAfter time.Time
}

// NewIssuer starts an Issuer whose clock reads now, "publisher" of the cast unless
// harness.Named says otherwise. Its key is the harness key of its host's name.
func NewIssuer(tb testing.TB, now time.Time, opts ...harness.Option) *Issuer {
	tb.Helper()
	opts = append(append([]harness.Option{harness.Named("publisher")}, opts...), harness.OnPort443())
	i := &Issuer{
		Origin: NewOrigin(tb, opts...), Now: now, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour),
	}
	i.Iss = Host(tb, i.Host)
	i.Key = harness.Key(tb, i.Name)
	i.Listed = i.ListedKey(tb, i.Key)
	i.ListEntitlementKeys(i.Listed)
	i.Revocations(RevocationList(now))
	return i
}

// ListedKey is k as the issuer's directory lists a key: kid its thumbprint, over the
// issuer's window.
func (i *Issuer) ListedKey(tb testing.TB, k harness.KeyPair) *forav1.JsonWebKey {
	tb.Helper()
	return EntitlementKey(tb, k, i.NotBefore, i.NotAfter)
}

// Grant is the entitlement the issuer grants sub for scopes, at its clock (Grant).
func (i *Issuer) Grant(sub helpers.Host, scopes ...string) helpers.Entitlement {
	return Grant(i.Iss, sub, i.Now, scopes...)
}

// Grant is the entitlement a test grants by default: iss grants sub scopes, issued an
// hour before now and lasting a day.
func Grant(iss, sub helpers.Host, now time.Time, scopes ...string) helpers.Entitlement {
	iat := now.Add(-time.Hour)
	return helpers.Entitlement{
		Issuer: iss, Subject: sub, Scopes: scopes, IssuedAt: iat, ExpiresAt: iat.Add(24 * time.Hour),
	}
}

// Mint signs e with the issuer's key, as Mint does.
func (i *Issuer) Mint(tb testing.TB, e helpers.Entitlement) string {
	tb.Helper()
	return Mint(tb, i.Key, i.NotAfter, e)
}

// Mint signs e with key, which its issuer's directory lists until notAfter, through
// helpers.MintEntitlement, and fails tb when the SDK refuses to mint it.
func Mint(tb testing.TB, key harness.KeyPair, notAfter time.Time, e helpers.Entitlement) string {
	tb.Helper()
	jwt, err := helpers.MintEntitlement(helpers.EntitlementSigningKey{Signer: key.Private, NotAfter: notAfter}, e)
	if err != nil {
		tb.Fatalf("stack: mint: %v", err)
	}
	return jwt
}

// PublisherManifest is a publisher's fora.json: the version, the publisher role, the
// entitlement_endpoint when endpoint is not empty, and contributors as its catalog
// contributors.
func PublisherManifest(endpoint string, contributors ...string) *forav1.WellKnownManifest {
	m := &forav1.WellKnownManifest{Ver: helpers.WellKnownManifestVersion, Role: forav1.Role_ROLE_PUBLISHER}
	if endpoint != "" {
		m.EntitlementEndpoint = &endpoint
	}
	for _, c := range contributors {
		m.CatalogContributors = append(m.CatalogContributors, &forav1.CatalogContributor{Domain: c})
	}
	return m
}
