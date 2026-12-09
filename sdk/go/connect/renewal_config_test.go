package connect_test

import (
	"context"
	"errors"
	"testing"
	"time"

	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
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
