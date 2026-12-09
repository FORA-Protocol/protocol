package connect_test

import (
	"context"
	"errors"
	"net/http"
	"reflect"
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

// TestRenewerKeepsWhatPassesItsChecks: an ISSUED answer replaces the issuer's record
// with the entitlements that pass the agent's checks; one for another agent is dropped
// and its reason kept. With no renew_after, the next renewal falls at 50 to 80 percent
// of the shortest lifetime kept, drawn afresh at each renewal.
func TestRenewerKeepsWhatPassesItsChecks(t *testing.T) {
	issuer := newEntitlementIssuer(t, issuerNow)
	issuer.answer(func(agent helpers.Host) (*forav1.IssueEntitlementsResponse, error) {
		daily := issuer.Grant(agent, "news:daily")
		daily.ExpiresAt = daily.IssuedAt.Add(4 * time.Hour)
		return &forav1.IssueEntitlementsResponse{
			Status: forav1.IssuanceStatus_ISSUANCE_STATUS_ISSUED,
			Entitlements: issuer.mint(t, issuer.Grant(agent, "news:premium"), daily,
				issuer.Grant(stack.Host(t, "other-agent.example"), "news:premium")),
		}, nil
	})
	store := storeHolding(t, issuer, &helpers.VerifiedEntitlement{JWT: "held"})
	res, err := renewerFor(t, issuer, store).Renew(t.Context(), issuer.URL+"/articles/1")
	if err != nil {
		t.Fatalf("Renew: %v", err)
	}
	rec, ok, _ := store.Get(t.Context(), issuer.ownSite())
	if !ok || !slices.Equal(jwtsOf(rec), issuer.issued()[:2]) || rec.LastRefusal != "holder_mismatch" ||
		res.Status != forav1.IssuanceStatus_ISSUANCE_STATUS_ISSUED {
		t.Fatalf("record %+v, want the agent's two entitlements in place of the one held, and the other "+
			"refused as holder_mismatch", rec)
	}
	life, iat := 4*time.Hour, issuerNow.Add(-time.Hour)
	if rec.RenewAt.Before(iat.Add(life/2)) || rec.RenewAt.After(iat.Add(life*8/10)) {
		t.Fatalf("RenewAt %s, want 50 to 80 percent of the shorter lifetime after %s", rec.RenewAt, iat)
	}
	if _, err := renewerFor(t, issuer, store).Renew(t.Context(), issuer.URL+"/articles/1"); err != nil {
		t.Fatalf("the second Renew: %v", err)
	}
	if again, _, _ := store.Get(t.Context(), issuer.ownSite()); again.RenewAt.Equal(rec.RenewAt) {
		t.Fatalf("two renewals both set RenewAt %s, want a fresh draw in the window each time", rec.RenewAt)
	}
}

// TestRenewerRenewsAtRenewAfter: an ISSUED answer that carries renew_after replaces the
// record and sets RenewAt to renew_after.
func TestRenewerRenewsAtRenewAfter(t *testing.T) {
	issuer := newEntitlementIssuer(t, issuerNow)
	renewAfter := issuerNow.Add(10 * time.Minute)
	issuer.answer(func(agent helpers.Host) (*forav1.IssueEntitlementsResponse, error) {
		return &forav1.IssueEntitlementsResponse{
			Status:       forav1.IssuanceStatus_ISSUANCE_STATUS_ISSUED,
			Entitlements: issuer.mint(t, issuer.Grant(agent, "news:premium")),
			RenewAfter:   timestamppb.New(renewAfter),
		}, nil
	})
	store := storeHolding(t, issuer, &helpers.VerifiedEntitlement{JWT: "held"})
	if _, err := renewerFor(t, issuer, store).Renew(t.Context(), issuer.URL+"/articles/1"); err != nil {
		t.Fatalf("Renew: %v", err)
	}
	rec, _, _ := store.Get(t.Context(), issuer.ownSite())
	if !slices.Equal(jwtsOf(rec), issuer.issued()) || len(rec.Entitlements) != 1 || !rec.RenewAt.Equal(renewAfter) {
		t.Fatalf("record %+v, want the one entitlement and RenewAt at renew_after %s", rec, renewAfter)
	}
}

// storeHolding is an entitlement store whose record for the issuer holds held.
func storeHolding(
	t *testing.T, issuer *entitlementIssuer, held ...*helpers.VerifiedEntitlement,
) foraconnect.EntitlementStore {
	t.Helper()
	store := foraconnect.NewMemoryEntitlementStore()
	if err := store.Put(t.Context(), foraconnect.IssuerRecord{Key: issuer.ownSite(), Entitlements: held}); err != nil {
		t.Fatal(err)
	}
	return store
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
	rec, _, _ := store.Get(t.Context(), issuer.ownSite())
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
// minute later when it names no delay ahead; permission_denied deletes the
// entitlements. Each refusal is the CallError itself, of the kind the package gives the
// issuer's code. An unauthenticated answer is TestRenewerKeepsTheRecordOnASigningFault.
func TestRenewerOnRefusals(t *testing.T) {
	issuer := newEntitlementIssuer(t, issuerNow)
	store := storeHolding(t, issuer, &helpers.VerifiedEntitlement{JWT: "held"})
	for _, c := range []struct {
		code       connectrpc.Code
		kind       foraconnect.CallErrorKind
		retryAfter string
		renewAt    time.Time
	}{
		{connectrpc.CodeUnavailable, foraconnect.CallUnreachable, "30", issuerNow.Add(30 * time.Second)},
		{connectrpc.CodeUnavailable, foraconnect.CallUnreachable, "soon", issuerNow.Add(time.Minute)},
		{connectrpc.CodeResourceExhausted, foraconnect.CallTooLarge, "", issuerNow.Add(time.Minute)},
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
		requireOwnCallError(t, err, c.kind)
		rec, ok, _ := store.Get(t.Context(), issuer.ownSite())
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
	requireOwnCallError(t, err, foraconnect.CallRefused)
	if _, ok, _ := store.Get(t.Context(), issuer.ownSite()); ok {
		t.Fatal("permission_denied kept the issuer's entitlements")
	}
}

// TestRenewerKeepsTheRecordOnASigningFault: a renewal the issuer answers
// unauthenticated is refused as signing_fault, a fault on the agent's own side, with the
// CallError itself, and leaves the record it held as it was: its entitlements, RenewAt
// and LastRefusal.
func TestRenewerKeepsTheRecordOnASigningFault(t *testing.T) {
	issuer := newEntitlementIssuer(t, issuerNow)
	held := foraconnect.IssuerRecord{
		Key: issuer.ownSite(), Entitlements: []*helpers.VerifiedEntitlement{{JWT: "held"}},
		RenewAt: issuerNow.Add(time.Hour), LastRefusal: connectrpc.CodeUnavailable.String(),
	}
	store := foraconnect.NewMemoryEntitlementStore()
	if err := store.Put(t.Context(), held); err != nil {
		t.Fatal(err)
	}
	stranger := foraconnect.WithSigner(stack.SignerUnder(t, harness.Key(t, "stranger"), harness.AgentKeyID))
	_, err := renewerFor(t, issuer, store, stranger).Renew(t.Context(), issuer.URL+"/a")
	_ = stack.Refused(t, err, "signing_fault")
	requireOwnCallError(t, err, foraconnect.CallRefused)
	if rec, ok, _ := store.Get(t.Context(), issuer.ownSite()); !ok || !slices.Equal(jwtsOf(rec), []string{"held"}) ||
		!rec.RenewAt.Equal(held.RenewAt) || rec.LastRefusal != held.LastRefusal {
		t.Fatalf("record %+v, want the one held, %+v, as it was", rec, held)
	}
}

// requireOwnCallError fails t unless err is itself a *CallError, not an error that
// wraps one, of kind want.
func requireOwnCallError(t *testing.T, err error, want foraconnect.CallErrorKind) {
	t.Helper()
	if reflect.TypeOf(err) != reflect.TypeFor[*foraconnect.CallError]() {
		t.Fatalf("err = %v, a %T; want a *CallError itself", err, err)
	}
	wantCallError(t, err, want)
}

// TestRenewerReturnsTheCallersContextError: a caller whose context ended before the
// site's fora.json was read gets that context's error as it is, not a CallError.
func TestRenewerReturnsTheCallersContextError(t *testing.T) {
	issuer := newEntitlementIssuer(t, issuerNow)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := renewerFor(t, issuer, foraconnect.NewMemoryEntitlementStore()).Renew(ctx, issuer.URL+"/a")
	var call *foraconnect.CallError
	if !errors.Is(err, context.Canceled) || errors.As(err, &call) {
		t.Fatalf("Renew with its context ended: %v, want context.Canceled as it is", err)
	}
}

// TestRenewerReadsTheSiteAgain: each renewal reads the site's fora.json again, so an
// endpoint the site repoints to a host it does not authorize is not called, and the
// renewal fails as not sent, a final verdict; and a purchase denied
// ENTITLEMENT_INVALID renews, while another denial does not.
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
	wantCallError(t, err, foraconnect.CallNotSent)
	if n := len(issuer.askedFor()); n != 1 {
		t.Fatalf("a repointed endpoint was called: the issuer was asked %d times", n)
	}
}

// TestRenewerKeepsTheRecordWhenItCannotCheck: an issued entitlement whose key directory
// cannot be read is no verdict on it, so the renewal fails with directory_unavailable
// and the record held is kept as it was.
func TestRenewerKeepsTheRecordWhenItCannotCheck(t *testing.T) {
	issuer := newEntitlementIssuer(t, issuerNow)
	issuer.issues(t, "news:premium")
	store := storeHolding(t, issuer, &helpers.VerifiedEntitlement{JWT: "held"})
	issuer.EntitlementKeys(harness.Bytes(nil).WithStatus(http.StatusServiceUnavailable))
	_, err := renewerFor(t, issuer, store).Renew(t.Context(), issuer.URL+"/a")
	_ = stack.Refused(t, err, "directory_unavailable")
	if issuer.EntitlementKeyHits() == 0 {
		t.Fatal("the issuer's key directory was never read")
	}
	if rec, _, _ := store.Get(t.Context(), issuer.ownSite()); len(rec.Entitlements) != 1 ||
		rec.Entitlements[0].JWT != "held" || rec.LastRefusal != "" {
		t.Fatalf("record %+v, want the one held, unchanged", rec)
	}
}

// TestRenewerSaysWhyItCouldNotCheck: when the issuer's entitlement key directory
// cannot be read, the renewal fails as unreachable, and the error keeps the key
// source's cause, so errors.Is finds it.
func TestRenewerSaysWhyItCouldNotCheck(t *testing.T) {
	issuer := newEntitlementIssuer(t, issuerNow)
	issuer.issues(t, "news:premium")
	issuer.EntitlementKeys(harness.Bytes(nil).WithStatus(http.StatusServiceUnavailable))
	_, err := renewerFor(t, issuer, foraconnect.NewMemoryEntitlementStore()).Renew(t.Context(), issuer.URL+"/a")
	_ = stack.Refused(t, err, "directory_unavailable")
	wantCallError(t, err, foraconnect.CallUnreachable)
	if !errors.Is(err, resolvers.ErrDirectoryUnavailable) {
		t.Fatalf("err = %v, want it to keep resolvers.ErrDirectoryUnavailable in its chain", err)
	}
}

// TestRenewerRetriesAnUnreadableSite: a fora.json that cannot be read fails the
// renewal as unreachable, worth retrying, with the cause in its chain, and the issuer
// is not asked.
func TestRenewerRetriesAnUnreadableSite(t *testing.T) {
	issuer := newEntitlementIssuer(t, issuerNow)
	issuer.Manifest(harness.Bytes(nil).WithStatus(http.StatusServiceUnavailable))
	_, err := renewerFor(t, issuer, foraconnect.NewMemoryEntitlementStore()).Renew(t.Context(), issuer.URL+"/a")
	wantCallError(t, err, foraconnect.CallUnreachable)
	if !errors.Is(err, resolvers.ErrDirectoryUnavailable) {
		t.Fatalf("err = %v, want resolvers.ErrDirectoryUnavailable in its chain", err)
	}
	if n := len(issuer.askedFor()); n != 0 {
		t.Fatalf("the issuer was asked %d times", n)
	}
}
