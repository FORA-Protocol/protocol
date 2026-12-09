package connect_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	connectrpc "connectrpc.com/connect"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

// The tests of this file serve the issuer on port 443, so none calls t.Parallel.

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

// TestRenewerSharesOneRenewalPerSite: a renewal asked for while another through the same site
// runs makes no issuer call of its own, and both callers get the one answer. A joiner sends
// nothing, so no public surface can show that it is waiting: the issuer holds the first call for
// sharedRenewalJoin after the second caller's fora.json read. The window can fail the test falsely,
// never pass it falsely: a second caller that misses the join, because it is slow or renewals are
// not shared, makes its own issuer call, which the gate's second arrival or the call count fails.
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
