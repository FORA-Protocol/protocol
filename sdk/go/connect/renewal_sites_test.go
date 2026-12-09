package connect_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	connectrpc "connectrpc.com/connect"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

// The tests of this file serve the issuer on port 443, so none calls t.Parallel. In
// each, two publisher sites name one issuer's endpoint: the issuer's own site, and
// publisher-b's (sharedSite).

// TestRenewerKeepsARecordPerSite: a renewal through one site stores the record of that
// site, and leaves the entitlements of the other site that names the same endpoint as
// they were.
func TestRenewerKeepsARecordPerSite(t *testing.T) {
	issuer := newEntitlementIssuer(t, issuerNow)
	site, shared := issuer.sharedSite(t)
	first := issuer.Mint(t, issuer.Grant(agentHost(t), "news:premium"))
	second := issuer.Mint(t, issuer.Grant(agentHost(t), "music:premium"))
	store := foraconnect.NewMemoryEntitlementStore()
	r := renewerFor(t, issuer, store)
	issuer.issues(first)
	if _, err := r.Renew(t.Context(), issuer.URL+"/a"); err != nil {
		t.Fatalf("Renew through the issuer's site: %v", err)
	}
	issuer.issues(second)
	res, err := r.Renew(t.Context(), site.URL+"/a")
	if err != nil {
		t.Fatalf("Renew through publisher-b: %v", err)
	}
	if res.Record.Key != shared {
		t.Fatalf("the renewal through publisher-b stored its record under %s, want %s", res.Record.Key, shared)
	}
	own, ok, _ := store.Get(t.Context(), issuer.ownSite())
	if !ok || !slices.Equal(jwtsOf(own), []string{first}) {
		t.Fatalf("the issuer's site's record %+v, want the entitlement issued through it, kept", own)
	}
	if rec, ok, _ := store.Get(t.Context(), shared); !ok || !slices.Equal(jwtsOf(rec), []string{second}) {
		t.Fatalf("publisher-b's record %+v, want the entitlement issued through it", rec)
	}
}

// TestRenewerDeletesOnlyTheRefusedSitesRecord: permission_denied on a renewal through
// one site deletes that site's record, and keeps the record of the other site that
// names the same endpoint.
func TestRenewerDeletesOnlyTheRefusedSitesRecord(t *testing.T) {
	issuer := newEntitlementIssuer(t, issuerNow)
	site, shared := issuer.sharedSite(t)
	jwt := issuer.Mint(t, issuer.Grant(agentHost(t), "news:premium"))
	issuer.issues(jwt)
	store := foraconnect.NewMemoryEntitlementStore()
	r := renewerFor(t, issuer, store)
	for _, u := range []string{issuer.URL + "/a", site.URL + "/a"} {
		if _, err := r.Renew(t.Context(), u); err != nil {
			t.Fatalf("Renew %s: %v", u, err)
		}
	}
	issuer.answer(func(helpers.Host) (*forav1.IssueEntitlementsResponse, error) {
		return nil, connectrpc.NewError(connectrpc.CodePermissionDenied, errors.New("not entitled"))
	})
	_, err := r.Renew(t.Context(), site.URL+"/a")
	requireCode(t, err, connectrpc.CodePermissionDenied)
	if _, ok, _ := store.Get(t.Context(), shared); ok {
		t.Fatal("permission_denied through publisher-b kept its record")
	}
	if own, ok, _ := store.Get(t.Context(), issuer.ownSite()); !ok || !slices.Equal(jwtsOf(own), []string{jwt}) {
		t.Fatalf("the issuer's site's record %+v, want its entitlement kept", own)
	}
}

// TestRenewerSharesNoRenewalAcrossSites: two renewals through two sites that name one
// endpoint, asked for at once, are two renewals. Both reach the issuer while it holds
// the first, and each record is stored under its own site. Two renewals through one
// site share one call (TestRenewerSharesOneRenewalPerSite).
func TestRenewerSharesNoRenewalAcrossSites(t *testing.T) {
	issuer, jwt, held := heldIssuer(t)
	site, shared := issuer.sharedSite(t)
	store := foraconnect.NewMemoryEntitlementStore()
	r := renewerFor(t, issuer, store)
	done := renewAtOnce(t, r, issuer.URL+"/a", site.URL+"/a")
	requireHeldTogether(t, held, 2, done)
	held.Open()
	for range 2 {
		if err := <-done; err != nil {
			t.Fatalf("Renew: %v", err)
		}
	}
	if n := len(issuer.askedFor()); n != 2 {
		t.Fatalf("the issuer was asked %d times for renewals through two sites, want twice", n)
	}
	for _, key := range []foraconnect.SiteIssuer{issuer.ownSite(), shared} {
		if rec, ok, _ := store.Get(t.Context(), key); !ok || !slices.Equal(jwtsOf(rec), []string{jwt}) {
			t.Fatalf("the record of %s: %+v, want the entitlement issued through it", key, rec)
		}
	}
}

// renewAtOnce starts a renewal through r for each of contentURLs, all at once, and
// returns the channel each one's error arrives on.
func renewAtOnce(t *testing.T, r *foraconnect.Renewer, contentURLs ...string) <-chan error {
	t.Helper()
	done := make(chan error, len(contentURLs))
	for _, u := range contentURLs {
		go func() {
			_, err := r.Renew(t.Context(), u)
			done <- err
		}()
	}
	return done
}

// requireHeldTogether fails t unless n renewals reach the issuer that holds them at
// held, within sharedRenewalBound and before any renewal ends (done): n renewals
// running at once, none sharing another's call.
func requireHeldTogether(t *testing.T, held *harness.Gate, n int, done <-chan error) {
	t.Helper()
	select {
	case <-held.Arrived(n):
	case err := <-done:
		t.Fatalf("a renewal ended (%v) before %d had reached the issuer, want them running at once", err, n)
	case <-time.After(sharedRenewalBound):
		t.Fatalf("fewer than %d renewals reached the issuer in %s, want each its own call", n, sharedRenewalBound)
	}
}
