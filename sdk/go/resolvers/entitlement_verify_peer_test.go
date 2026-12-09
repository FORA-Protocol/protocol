package resolvers_test

import (
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

// TestVerifyPresentationOverTheResolvers drives the Exchange's check end to end over
// the network: the agent's WBA directory and the issuer's entitlement key directory and
// revocation list are served by peers, and VerifyPresentation reads them through the
// resolvers' KeySources. An entitlement from the issuer covers the gated term; once the
// issuer's list names its key, a fresh verifier skips it as revoked. It serves on port
// 443, so it does not call t.Parallel.
func TestVerifyPresentationOverTheResolvers(t *testing.T) {
	issuer := newIssuerOrigin(t)
	signing := harness.Key(t, "issuer-k1")
	listed := stack.EntitlementKey(t, signing, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(48*time.Hour))
	issuer.ListEntitlementKeys(listed)
	issuer.Revocations(stack.RevocationList(wbaAnchor))
	agent := newWBAOrigin(t, harness.Named("agent"))
	agentPriv, agentKey := newSigningKey("agent-k1", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(48*time.Hour))
	agent.setWBA(marshalWBA(agentKey))

	iss, agentHost := stack.Host(t, issuer.Host), stack.Host(t, agent.Host)
	exchange := stack.Host(t, "exchange.fora.test")
	key := helpers.EntitlementSigningKey{Signer: signing.Private, NotAfter: wbaAnchor.Add(48 * time.Hour)}
	ent, err := helpers.MintEntitlement(key,
		helpers.Entitlement{
			Issuer: iss, Subject: agentHost, Scopes: []string{"news:premium"},
			IssuedAt: wbaAnchor.Add(-time.Minute), ExpiresAt: wbaAnchor.Add(time.Hour),
		})
	if err != nil {
		t.Fatal(err)
	}
	d, err := helpers.PackPresentation(helpers.Presentation{
		Key: agentPriv, Agent: agentHost, Audience: exchange, Entitlements: []string{ent}, Now: wbaAnchor,
	})
	if err != nil {
		t.Fatal(err)
	}
	verify := func() *helpers.DelegationResult {
		t.Helper()
		res, err := helpers.VerifyPresentation(t.Context(), helpers.DelegationCheck{
			Delegation: d, RequesterDomain: agentHost, Caller: agentHost, Self: exchange,
			Terms: []helpers.Term{{ID: "premium", Publisher: iss, Scopes: []string{"news:premium"}}},
			AuthorizeIssuer: func(h helpers.Host, term helpers.Term) helpers.IssuerVerdict {
				if h == term.Publisher {
					return helpers.IssuerAuthorized
				}
				return helpers.IssuerNotListed
			},
			AgentKeys:       wbaResolver(agent.Trust),
			EntitlementKeys: entitlementResolver(issuer, func() time.Time { return wbaAnchor }, nil),
			Now:             wbaAnchor,
		})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if res := verify(); !res.Visible("premium") || res.Covering("premium").JWT != ent {
		t.Fatalf("Reason %q, entitlements %+v; want the entitlement to cover the term", res.Reason, res.Entitlements)
	}
	issuer.Revocations(stack.RevocationList(wbaAnchor.Add(time.Minute), listed.GetKid()))
	res := verify()
	if res.Visible("premium") || len(res.Entitlements) != 1 || res.Entitlements[0].Reason != helpers.ReasonRevokedKey {
		t.Fatalf("after revocation: %+v, want the entitlement skipped as revoked", res.Entitlements)
	}
}
