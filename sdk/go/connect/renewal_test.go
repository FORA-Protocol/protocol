package connect_test

import (
	"errors"
	"slices"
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
			RootCAs: issuer.Trust, Now: func() time.Time { return issuerNow },
		}),
		Read:          resolvers.ReadOptions{RootCAs: issuer.Trust},
		ClientOptions: append(stack.ClientOptions(t, issuer.Peer), extra...),
		Now:           func() time.Time { return issuerNow },
	})
}

// TestRenewerKeepsWhatPassesItsChecks: an ISSUED answer replaces the issuer's record
// with the entitlements that pass the agent's checks; one for another agent is dropped
// and its reason kept. With no renew_after, the next renewal falls at 50 to 80 percent
// of the shortest lifetime kept.
func TestRenewerKeepsWhatPassesItsChecks(t *testing.T) {
	issuer := newEntitlementIssuer(t, issuerNow)
	mine := issuer.mint(t, agentHost(t), "news:premium")
	short := issuer.mintLasting(t, agentHost(t), 4*time.Hour, "news:daily")
	theirs := issuer.mint(t, stack.Host(t, "other-agent.example"), "news:premium")
	answerIssued(issuer, nil, mine, short, theirs)
	store := storeHolding(t, issuer, &helpers.VerifiedEntitlement{JWT: "held"})
	res, err := renewerFor(t, issuer, store).Renew(t.Context(), issuer.URL+"/articles/1")
	if err != nil {
		t.Fatalf("Renew: %v", err)
	}
	rec, ok, _ := store.Get(t.Context(), issuer.host)
	if !ok || !slices.Equal(jwtsOf(rec), []string{mine, short}) || rec.LastRefusal != "holder_mismatch" ||
		res.Status != forav1.IssuanceStatus_ISSUANCE_STATUS_ISSUED {
		t.Fatalf("record %+v, want the agent's two entitlements in place of the one held, and the other "+
			"refused as holder_mismatch", rec)
	}
	life, iat := 4*time.Hour, issuerNow.Add(-time.Hour)
	if rec.RenewAt.Before(iat.Add(life/2)) || rec.RenewAt.After(iat.Add(life*8/10)) {
		t.Fatalf("RenewAt %s, want 50 to 80 percent of the shorter lifetime after %s", rec.RenewAt, iat)
	}
}

// TestRenewerRenewsAtRenewAfter: an ISSUED answer that carries renew_after replaces the
// record and sets RenewAt to renew_after.
func TestRenewerRenewsAtRenewAfter(t *testing.T) {
	issuer := newEntitlementIssuer(t, issuerNow)
	mine := issuer.mint(t, agentHost(t), "news:premium")
	renewAfter := issuerNow.Add(10 * time.Minute)
	answerIssued(issuer, timestamppb.New(renewAfter), mine)
	store := storeHolding(t, issuer, &helpers.VerifiedEntitlement{JWT: "held"})
	if _, err := renewerFor(t, issuer, store).Renew(t.Context(), issuer.URL+"/articles/1"); err != nil {
		t.Fatalf("Renew: %v", err)
	}
	rec, _, _ := store.Get(t.Context(), issuer.host)
	if !slices.Equal(jwtsOf(rec), []string{mine}) || !rec.RenewAt.Equal(renewAfter) {
		t.Fatalf("record %+v, want the one entitlement and RenewAt at renew_after %s", rec, renewAfter)
	}
}

// answerIssued scripts the issuer to answer ISSUED with ents and renewAfter.
func answerIssued(issuer *entitlementIssuer, renewAfter *timestamppb.Timestamp, ents ...string) {
	issuer.answer(func(helpers.Host) (*forav1.IssueEntitlementsResponse, error) {
		return &forav1.IssueEntitlementsResponse{
			Status: forav1.IssuanceStatus_ISSUANCE_STATUS_ISSUED, Entitlements: ents, RenewAfter: renewAfter,
		}, nil
	})
}

// storeHolding is an entitlement store whose record for the issuer holds held.
func storeHolding(
	t *testing.T, issuer *entitlementIssuer, held ...*helpers.VerifiedEntitlement,
) foraconnect.EntitlementStore {
	t.Helper()
	store := foraconnect.NewMemoryEntitlementStore()
	if err := store.Put(t.Context(), foraconnect.IssuerRecord{Issuer: issuer.host, Entitlements: held}); err != nil {
		t.Fatal(err)
	}
	return store
}

// jwtsOf returns the entitlements rec holds, in order.
func jwtsOf(rec foraconnect.IssuerRecord) []string {
	out := make([]string, len(rec.Entitlements))
	for i, e := range rec.Entitlements {
		out[i] = e.JWT
	}
	return out
}

// TestRenewerFollowsTheIssuersStatus: PENDING keeps what the agent holds and renews at
// renew_after; ENROLLMENT_REQUIRED records the enrollment for the human.
func TestRenewerFollowsTheIssuersStatus(t *testing.T) {
	issuer := newEntitlementIssuer(t, issuerNow)
	held := &helpers.VerifiedEntitlement{JWT: "held"}
	store := storeHolding(t, issuer, held)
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

// TestRenewerOnRefusals: unavailable and resource_exhausted keep the issuer's
// entitlements, record the code as the last refusal, and renew after Retry-After, or a
// minute later when it names no number of seconds; permission_denied deletes the
// entitlements; unauthenticated is a signing fault.
func TestRenewerOnRefusals(t *testing.T) {
	issuer := newEntitlementIssuer(t, issuerNow)
	store := storeHolding(t, issuer, &helpers.VerifiedEntitlement{JWT: "held"})
	for _, c := range []struct {
		code       connectrpc.Code
		retryAfter string
		renewAt    time.Time
	}{
		{connectrpc.CodeUnavailable, "30", issuerNow.Add(30 * time.Second)},
		{connectrpc.CodeUnavailable, "soon", issuerNow.Add(time.Minute)},
		{connectrpc.CodeResourceExhausted, "", issuerNow.Add(time.Minute)},
	} {
		issuer.answer(func(helpers.Host) (*forav1.IssueEntitlementsResponse, error) {
			outage := connectrpc.NewError(c.code, errors.New("down"))
			if c.retryAfter != "" {
				outage.Meta().Set("Retry-After", c.retryAfter)
			}
			return nil, outage
		})
		_, err := renewerFor(t, issuer, store).Renew(t.Context(), issuer.URL+"/a")
		requireCode(t, err, c.code)
		rec, ok, _ := store.Get(t.Context(), issuer.host)
		if !ok || !slices.Equal(jwtsOf(rec), []string{"held"}) || !rec.RenewAt.Equal(c.renewAt) ||
			rec.LastRefusal != c.code.String() {
			t.Fatalf("%s, Retry-After %q: record %+v, want the entitlements kept, RenewAt %s and the code "+
				"as the last refusal", c.code, c.retryAfter, rec, c.renewAt)
		}
	}
	issuer.answer(func(helpers.Host) (*forav1.IssueEntitlementsResponse, error) {
		return nil, connectrpc.NewError(connectrpc.CodePermissionDenied, errors.New("not entitled"))
	})
	_, err := renewerFor(t, issuer, store).Renew(t.Context(), issuer.URL+"/a")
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
