package connect_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// The tests of this file serve the issuer on port 443, so none calls t.Parallel.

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
// one call on the offer-derived leg is allowed, WithHTTPClient's Timeout here. An
// entitlement key directory that answers and then stalls is read over the key source's
// own client, whose timeout is longer, so the renewal fails at its own bound, not
// before, as unreachable, with the renewal's deadline in its chain. The renewal ends
// between three and four times the call's timeout after it starts, a window that only
// three of the whole multiples falls in.
func TestRenewerBoundsTheRenewalByTheLeg(t *testing.T) {
	const call = time.Second
	issuer := newEntitlementIssuer(t, issuerNow)
	issuer.issues(t, "news:premium")
	issuer.EntitlementKeys(harness.Stall(nil))
	own := harness.OwnClient(t, issuer.Target)
	own.Timeout = call
	start := harness.Wall()
	_, err := renewerFor(t, issuer, foraconnect.NewMemoryEntitlementStore(), foraconnect.WithHTTPClient(own)).
		Renew(t.Context(), issuer.URL+"/a")
	if elapsed := time.Since(start); err == nil || elapsed < 3*call || elapsed >= 4*call {
		t.Fatalf("Renew against a stalled key directory: %v after %v, want a failure at three times %v",
			err, elapsed, call)
	}
	wantCallError(t, err, foraconnect.CallUnreachable)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the renewal's deadline in its chain", err)
	}
}

// TestNewRenewerNeedsWhatItChecksWith: the agent's own host, the sub of every
// entitlement it keeps, is the host of the directory its signature agent names, and an
// entitlement is checked against its issuer's keys, so no Renewer is built without a
// signature agent, with one that names no key directory, or without a key source for
// the issuers' entitlement keys.
func TestNewRenewerNeedsWhatItChecksWith(t *testing.T) {
	keys := resolvers.NewEntitlementKeyResolver(resolvers.EntitlementKeyResolverOptions{})
	signatureAgent := foraconnect.WithSignatureAgent(harness.AgentDirectory)
	for reason, cfg := range map[string]foraconnect.RenewerConfig{
		"signature_agent_required": {EntitlementKeys: keys},
		"signature_agent_not_key_directory": {
			EntitlementKeys: keys,
			ClientOptions:   []foraconnect.ClientOption{foraconnect.WithSignatureAgent(harness.AgentDirectory + "/elsewhere")},
		},
		"entitlement_keys_required": {ClientOptions: []foraconnect.ClientOption{signatureAgent}},
	} {
		t.Run(reason, func(t *testing.T) {
			r, err := foraconnect.NewRenewer(cfg)
			_ = stack.Refused(t, err, reason)
			wantCallError(t, err, foraconnect.CallMalformed)
			if r != nil {
				t.Fatal("NewRenewer built a Renewer it could not check an entitlement with")
			}
		})
	}
}

// TestNewRenewerKeepsItsRecordsInMemoryByDefault: a Renewer built with no store keeps
// its records in one of its own, so a PENDING answer after an ISSUED one still holds
// what the first renewal kept.
func TestNewRenewerKeepsItsRecordsInMemoryByDefault(t *testing.T) {
	issuer := newEntitlementIssuer(t, issuerNow)
	issuer.issues(t, "news:premium")
	r := renewerFor(t, issuer, nil)
	if res, err := r.Renew(t.Context(), issuer.URL+"/a"); err != nil || len(res.Record.Entitlements) != 1 {
		t.Fatalf("Renew with no store: %+v, %v; want the one entitlement issued", res, err)
	}
	issuer.answer(func(helpers.Host) (*forav1.IssueEntitlementsResponse, error) {
		return &forav1.IssueEntitlementsResponse{Status: forav1.IssuanceStatus_ISSUANCE_STATUS_PENDING}, nil
	})
	res, err := r.Renew(t.Context(), issuer.URL+"/a")
	if err != nil || !slices.Equal(jwtsOf(res.Record), issuer.issued()) {
		t.Fatalf("PENDING after ISSUED with no store: %+v, %v; want the entitlement the first renewal kept", res, err)
	}
}
