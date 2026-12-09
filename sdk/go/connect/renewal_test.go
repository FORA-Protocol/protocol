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

// TestRenewerBoundsTheSiteRead: the fora.json read takes the bound of the
// offer-derived leg, WithHTTPClient's Timeout here, so a site that answers and then
// stalls fails the renewal at that bound.
func TestRenewerBoundsTheSiteRead(t *testing.T) {
	issuer := newEntitlementIssuer(t, issuerNow)
	issuer.Manifest(harness.Stall(nil))
	own := harness.OwnClient(t, issuer.Target)
	own.Timeout = 500 * time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	start := harness.Wall()
	_, err := renewerFor(t, issuer, foraconnect.NewMemoryEntitlementStore(), foraconnect.WithHTTPClient(own)).
		Renew(ctx, issuer.URL+"/a")
	if elapsed := time.Since(start); err == nil || elapsed > 5*time.Second {
		t.Fatalf("Renew against a stalled site: %v after %v, want a failure at the leg's bound", err, elapsed)
	}
	wantCallError(t, err, foraconnect.CallUnreachable)
}

// TestRenewerBoundsTheRenewalByTheLeg: one shared renewal is allowed three times what
// one call on the offer-derived leg is allowed, WithHTTPClient's Timeout here, so an
// entitlement key directory that answers and then stalls fails the renewal at that
// bound, as unreachable, with the renewal's deadline in its chain.
func TestRenewerBoundsTheRenewalByTheLeg(t *testing.T) {
	issuer := newEntitlementIssuer(t, issuerNow)
	issuer.issues(t, "news:premium")
	issuer.EntitlementKeys(harness.Stall(nil))
	own := harness.OwnClient(t, issuer.Target)
	own.Timeout = 500 * time.Millisecond
	start := harness.Wall()
	_, err := renewerFor(t, issuer, foraconnect.NewMemoryEntitlementStore(), foraconnect.WithHTTPClient(own)).
		Renew(t.Context(), issuer.URL+"/a")
	if elapsed := time.Since(start); err == nil || elapsed > 5*time.Second {
		t.Fatalf("Renew against a stalled key directory: %v after %v, want a failure at the renewal's bound",
			err, elapsed)
	}
	wantCallError(t, err, foraconnect.CallUnreachable)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the renewal's deadline in its chain", err)
	}
}

// TestNewRenewerNeedsASignatureAgent: the agent's own host, the sub of every
// entitlement it keeps, is the host of the directory its signature agent names, so no
// Renewer is built without a signature agent, or with one that names no key directory.
func TestNewRenewerNeedsASignatureAgent(t *testing.T) {
	for reason, opts := range map[string][]foraconnect.ClientOption{
		"signature_agent_required": nil,
		"signature_agent_not_key_directory": {
			foraconnect.WithSignatureAgent(harness.AgentDirectory + "/elsewhere"),
		},
	} {
		t.Run(reason, func(t *testing.T) {
			r, err := foraconnect.NewRenewer(foraconnect.RenewerConfig{
				Store: foraconnect.NewMemoryEntitlementStore(), ClientOptions: opts,
			})
			_ = stack.Refused(t, err, reason)
			wantCallError(t, err, foraconnect.CallMalformed)
			if r != nil {
				t.Fatal("NewRenewer built a Renewer whose own host it could not read")
			}
		})
	}
}

// TestRenewerReadsTheRecordOnceTheIssuerAnswers: a record another renewal stored while
// the issuer was answering is the one a refusal and a PENDING answer update, not the
// one held before the call. Retry-After may be an HTTP date, and is bounded at a day.
func TestRenewerReadsTheRecordOnceTheIssuerAnswers(t *testing.T) {
	issuer := newEntitlementIssuer(t, issuerNow)
	store := foraconnect.NewMemoryEntitlementStore()
	stored := func(jwt string) {
		t.Helper()
		if err := store.Put(t.Context(), foraconnect.IssuerRecord{
			Key: issuer.ownSite(), Entitlements: []*helpers.VerifiedEntitlement{{JWT: jwt}},
		}); err != nil {
			t.Error(err)
		}
	}
	for _, c := range []struct {
		name, retryAfter string
		want             time.Time
	}{
		{"an HTTP date", issuerNow.Add(90 * time.Second).Format(http.TimeFormat), issuerNow.Add(90 * time.Second)},
		{"seconds past a day", "9999999999", issuerNow.Add(24 * time.Hour)},
		{"an HTTP date past a day", issuerNow.Add(48 * time.Hour).Format(http.TimeFormat), issuerNow.Add(24 * time.Hour)},
	} {
		stored("held")
		issuer.answer(func(helpers.Host) (*forav1.IssueEntitlementsResponse, error) {
			stored("stored meanwhile")
			busy := connectrpc.NewError(connectrpc.CodeResourceExhausted, errors.New("busy"))
			busy.Meta().Set("Retry-After", c.retryAfter)
			return nil, busy
		})
		_, err := renewerFor(t, issuer, store).Renew(t.Context(), issuer.URL+"/a")
		requireCode(t, err, connectrpc.CodeResourceExhausted)
		if rec, _, _ := store.Get(t.Context(), issuer.ownSite()); len(rec.Entitlements) != 1 ||
			rec.Entitlements[0].JWT != "stored meanwhile" || !rec.RenewAt.Equal(c.want) {
			t.Fatalf("%s: record %+v, want the one stored meanwhile, renewing at %s", c.name, rec, c.want)
		}
	}
	stored("held")
	issuer.answer(func(helpers.Host) (*forav1.IssueEntitlementsResponse, error) {
		stored("stored meanwhile")
		return &forav1.IssueEntitlementsResponse{Status: forav1.IssuanceStatus_ISSUANCE_STATUS_PENDING}, nil
	})
	if _, err := renewerFor(t, issuer, store).Renew(t.Context(), issuer.URL+"/a"); err != nil {
		t.Fatalf("PENDING: %v", err)
	}
	if rec, _, _ := store.Get(t.Context(), issuer.ownSite()); len(rec.Entitlements) != 1 ||
		rec.Entitlements[0].JWT != "stored meanwhile" {
		t.Fatalf("PENDING: record %+v, want the one stored meanwhile", rec)
	}
}

// TestRenewerOutlivesTheCallerThatStartedIt: a caller whose context ends stops waiting
// at once, and the renewal it started still gets the issuer's answer, checks what it
// issued and stores it.
func TestRenewerOutlivesTheCallerThatStartedIt(t *testing.T) {
	issuer, held := heldIssuer(t)
	store := &announcingStore{EntitlementStore: foraconnect.NewMemoryEntitlementStore(), put: make(chan struct{}, 1)}
	r := renewerFor(t, issuer, store)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, err := r.Renew(ctx, issuer.URL+"/a")
		done <- err
	}()
	<-held.Reached()
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Renew after its context ended: %v, want context.Canceled", err)
	}
	held.Open()
	<-store.put
	if rec, _, _ := store.Get(t.Context(), issuer.ownSite()); len(rec.Entitlements) != 1 ||
		!slices.Equal(jwtsOf(rec), issuer.issued()) {
		t.Fatalf("record %+v, want the entitlement the issuer issued", rec)
	}
}

// announcingStore is an EntitlementStore that announces each record it stores.
type announcingStore struct {
	foraconnect.EntitlementStore
	put chan struct{}
}

func (s *announcingStore) Put(ctx context.Context, rec foraconnect.IssuerRecord) error {
	err := s.EntitlementStore.Put(ctx, rec)
	s.put <- struct{}{}
	return err
}

// TestRenewerSharesOneRenewalPerSite: a renewal asked for while another through the
// same site runs makes no call to the issuer of its own, and both callers get the one
// answer. The issuer holds the first renewal's call while the second caller reads the
// site's fora.json and joins it. A caller that joins a running renewal sends nothing,
// so no peer sees it join: after the second caller's fora.json read the issuer keeps
// the first call held for sharedRenewalJoin, and a second call that reaches it in that
// time fails the test at once. Once released, the first renewal still reads the
// issuer's key directory and its revocation list before it ends.
func TestRenewerSharesOneRenewalPerSite(t *testing.T) {
	issuer, held := heldIssuer(t)
	reads := make(chan struct{}, 2)
	issuer.Manifest(func() any {
		reads <- struct{}{}
		return stack.PublisherManifest(issuer.URL + "/")
	})
	r := renewerFor(t, issuer, foraconnect.NewMemoryEntitlementStore())
	type outcome struct {
		res *foraconnect.RenewResult
		err error
	}
	done := make(chan outcome, 2)
	renew := func() {
		res, err := r.Renew(t.Context(), issuer.URL+"/a")
		done <- outcome{res, err}
	}
	go renew()
	<-reads
	<-held.Reached()
	go renew()
	<-reads
	select {
	case <-held.Arrived(2):
		t.Fatal("a second renewal through the site called the issuer while the first one was running")
	case o := <-done:
		t.Fatalf("a renewal ended (%+v, %v) while the issuer held the first one", o.res, o.err)
	case <-time.After(sharedRenewalJoin):
	}
	held.Open()
	for range 2 {
		o := <-done
		if o.err != nil || !slices.Equal(jwtsOf(o.res.Record), issuer.issued()) {
			t.Fatalf("Renew: %+v, %v; want the one entitlement the issuer issued", o.res, o.err)
		}
	}
	if n := len(issuer.askedFor()); n != 1 {
		t.Fatalf("the issuer was asked %d times for two renewals asked for at once, want once", n)
	}
}
