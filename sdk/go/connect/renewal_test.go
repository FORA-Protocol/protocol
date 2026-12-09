package connect_test

import (
	"errors"
	"testing"
	"time"

	connectrpc "connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// The tests of this file serve the issuer on port 443, so none calls t.Parallel.

// renewerFor is the fixture agent's Renewer for the issuer's site, at the issuer's
// clock, with its store.
func renewerFor(t *testing.T, issuer *entitlementIssuer, store foraconnect.EntitlementStore,
	extra ...foraconnect.ClientOption,
) *foraconnect.Renewer {
	t.Helper()
	return foraconnect.NewRenewer(foraconnect.RenewerConfig{
		Store: store, Self: agentHost(t),
		EntitlementKeys: resolvers.NewEntitlementKeyResolver(resolvers.EntitlementKeyResolverOptions{
			WBAKeyResolverOptions: resolvers.WBAKeyResolverOptions{
				RootCAs: issuer.Trust, Now: func() time.Time { return issuerNow },
			},
		}),
		Read:          resolvers.ReadOptions{RootCAs: issuer.Trust},
		ClientOptions: append(stack.ClientOptions(t, issuer.Peer), extra...),
		Now:           func() time.Time { return issuerNow },
	})
}

// TestRenewerKeepsWhatPassesItsChecks: an ISSUED answer replaces the issuer's record
// with the entitlements that pass the agent's checks; one for another agent is dropped
// and its reason kept, and the next renewal falls at 50 to 80 percent of the lifetime.
func TestRenewerKeepsWhatPassesItsChecks(t *testing.T) {
	issuer := newEntitlementIssuer(t, issuerNow)
	mine := issuer.mint(t, agentHost(t), "news:premium")
	theirs := issuer.mint(t, mustHost(t, "other-agent.example"), "news:premium")
	issuer.answer(func(helpers.Host) (*forav1.IssueEntitlementsResponse, error) {
		return &forav1.IssueEntitlementsResponse{
			Status: forav1.IssuanceStatus_ISSUANCE_STATUS_ISSUED, Entitlements: []string{mine, theirs},
		}, nil
	})
	store := foraconnect.NewMemoryEntitlementStore()
	res, err := renewerFor(t, issuer, store).Renew(t.Context(), issuer.URL+"/articles/1")
	if err != nil {
		t.Fatalf("Renew: %v", err)
	}
	rec, ok, _ := store.Get(t.Context(), issuer.host)
	if !ok || len(rec.Entitlements) != 1 || rec.Entitlements[0].JWT != mine || rec.LastRefusal != "holder_mismatch" ||
		res.Status != forav1.IssuanceStatus_ISSUANCE_STATUS_ISSUED {
		t.Fatalf("record %+v, want the agent's entitlement kept and the other refused as holder_mismatch", rec)
	}
	life := 24 * time.Hour
	issued := issuerNow.Add(-time.Hour)
	if rec.RenewAt.Before(issued.Add(life/2)) || rec.RenewAt.After(issued.Add(life*8/10)) {
		t.Fatalf("RenewAt %s, want 50 to 80 percent of the lifetime after %s", rec.RenewAt, issued)
	}
}

// TestRenewerFollowsTheIssuersStatus: PENDING keeps what the agent holds and renews at
// renew_after; ENROLLMENT_REQUIRED records the enrollment for the human.
func TestRenewerFollowsTheIssuersStatus(t *testing.T) {
	issuer := newEntitlementIssuer(t, issuerNow)
	held := &helpers.VerifiedEntitlement{JWT: "held"}
	store := foraconnect.NewMemoryEntitlementStore()
	if err := store.Put(t.Context(), foraconnect.IssuerRecord{
		Issuer: issuer.host, Entitlements: []*helpers.VerifiedEntitlement{held},
	}); err != nil {
		t.Fatal(err)
	}
	renewAfter := issuerNow.Add(10 * time.Minute)
	issuer.answer(func(helpers.Host) (*forav1.IssueEntitlementsResponse, error) {
		return &forav1.IssueEntitlementsResponse{
			Status: forav1.IssuanceStatus_ISSUANCE_STATUS_PENDING, RenewAfter: timestamppb.New(renewAfter),
		}, nil
	})
	if _, err := renewerFor(t, issuer, store).Renew(t.Context(), issuer.URL+"/a"); err != nil {
		t.Fatalf("Renew: %v", err)
	}
	rec, _, _ := store.Get(t.Context(), issuer.host)
	if len(rec.Entitlements) != 1 || rec.Entitlements[0] != held || !rec.RenewAt.Equal(renewAfter) {
		t.Fatalf("PENDING: record %+v, want what was held and RenewAt at renew_after", rec)
	}
	issuer.answer(func(helpers.Host) (*forav1.IssueEntitlementsResponse, error) {
		return &forav1.IssueEntitlementsResponse{
			Status:     forav1.IssuanceStatus_ISSUANCE_STATUS_ENROLLMENT_REQUIRED,
			Enrollment: &forav1.Enrollment{EnrollUri: issuer.URL + "/enroll", UserCode: "ABCD"},
		}, nil
	})
	res, err := renewerFor(t, issuer, store).Renew(t.Context(), issuer.URL+"/a")
	if err != nil || res.Record.Enrollment.GetUserCode() != "ABCD" {
		t.Fatalf("ENROLLMENT_REQUIRED: %+v, %v; want the enrollment", res, err)
	}
}

// TestRenewerOnRefusals: permission_denied deletes the issuer's entitlements;
// unavailable keeps them and renews after Retry-After; unauthenticated is a signing
// fault.
func TestRenewerOnRefusals(t *testing.T) {
	issuer := newEntitlementIssuer(t, issuerNow)
	store := foraconnect.NewMemoryEntitlementStore()
	put := func() {
		t.Helper()
		if err := store.Put(t.Context(), foraconnect.IssuerRecord{
			Issuer: issuer.host, Entitlements: []*helpers.VerifiedEntitlement{{JWT: "held"}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	put()
	issuer.answer(func(helpers.Host) (*forav1.IssueEntitlementsResponse, error) {
		outage := connectrpc.NewError(connectrpc.CodeUnavailable, errors.New("down"))
		outage.Meta().Set("Retry-After", "30")
		return nil, outage
	})
	_, err := renewerFor(t, issuer, store).Renew(t.Context(), issuer.URL+"/a")
	requireCode(t, err, connectrpc.CodeUnavailable)
	if rec, ok, _ := store.Get(t.Context(), issuer.host); !ok || len(rec.Entitlements) != 1 ||
		!rec.RenewAt.Equal(issuerNow.Add(30*time.Second)) {
		t.Fatalf("unavailable: record %+v, want the entitlements kept and RenewAt after Retry-After", rec)
	}
	issuer.answer(func(helpers.Host) (*forav1.IssueEntitlementsResponse, error) {
		return nil, connectrpc.NewError(connectrpc.CodePermissionDenied, errors.New("not entitled"))
	})
	_, err = renewerFor(t, issuer, store).Renew(t.Context(), issuer.URL+"/a")
	requireCode(t, err, connectrpc.CodePermissionDenied)
	if _, ok, _ := store.Get(t.Context(), issuer.host); ok {
		t.Fatal("permission_denied kept the issuer's entitlements")
	}
	stranger := foraconnect.WithSigner(stack.SignerUnder(t, harness.Key(t, "stranger"), harness.AgentKeyID))
	_, err = renewerFor(t, issuer, store, stranger).Renew(t.Context(), issuer.URL+"/a")
	_ = stack.Refused(t, err, "signing_fault")
}

// TestRenewerReadsTheSiteAgain: each renewal reads the site's fora.json again, so an
// endpoint the site repoints to a host it does not authorize is not called; and a
// purchase denied ENTITLEMENT_INVALID renews, while another denial does not.
func TestRenewerReadsTheSiteAgain(t *testing.T) {
	issuer := newEntitlementIssuer(t, issuerNow)
	issuer.answer(func(helpers.Host) (*forav1.IssueEntitlementsResponse, error) {
		return &forav1.IssueEntitlementsResponse{Status: forav1.IssuanceStatus_ISSUANCE_STATUS_PENDING}, nil
	})
	store := foraconnect.NewMemoryEntitlementStore()
	r := renewerFor(t, issuer, store)
	if res, err := r.RenewOnDenial(t.Context(), issuer.URL+"/a",
		forav1.DenialReason_DENIAL_REASON_ENTITLEMENT_EXPIRED); res != nil || err != nil {
		t.Fatalf("another denial renewed: %+v, %v", res, err)
	}
	if _, err := r.RenewOnDenial(t.Context(), issuer.URL+"/a",
		forav1.DenialReason_DENIAL_REASON_ENTITLEMENT_INVALID); err != nil {
		t.Fatalf("ENTITLEMENT_INVALID: %v", err)
	}
	if n := len(issuer.askedFor()); n != 1 {
		t.Fatalf("the issuer was asked %d times, want once", n)
	}
	issuer.setEndpoint("https://exchange.fora.test/")
	_, err := r.Renew(t.Context(), issuer.URL+"/a")
	_ = stack.Refused(t, err, "no_entitlement_endpoint")
	if n := len(issuer.askedFor()); n != 1 {
		t.Fatalf("a repointed endpoint was called: the issuer was asked %d times", n)
	}
}
