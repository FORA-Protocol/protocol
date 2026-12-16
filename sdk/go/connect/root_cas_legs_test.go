package connect_test

// The trust parameter, WithRootCAs, on every leg the clients build themselves (the
// constructors in client.go, broker.go, catalog.go and admin.go, and the leg bases in
// options.go):
//
//   - the home leg of each client, when WithHTTPClient supplies no transport:
//     Client.Discover, BrokerClient.Resolve, CatalogClient.PushResources and
//     AdminClient.SetTenantFeeRate. The home leg dials the base URL its caller
//     configured, so it is built without the SSRF guard (Unguarded), and so is the read
//     of the Broker's identity directory, NewIdentifiedBrokerClient, on the same leg;
//   - the offer-derived leg: ReportUsage, routed through an injected endpoint
//     resolver that fetches nothing, so the leg's own trust is the only one in
//     play;
//   - the offer-derived leg over WithGuardedBaseTransport, with a base whose own
//     root set trusts nothing, so WithRootCAs must replace that root set and keep
//     the base's other TLS settings (harness.UntrustingBase);
//   - the default endpoint resolver: ReportUsage;
//   - the default registration-requirements reader: Register;
//   - the delivery fetch: Fetch;
//   - an EntitlementClient's calls: IssueEntitlements;
//   - a Renewer's read of a site's fora.json: Renew.
//
// Two tests drive this one table: TestEveryClientLegKeepsTheGuardUnderRootCAs in
// process (stack.KeepGuard), and TestEveryClientLegTrustsOnlyItsRootCAs in
// the peer suite (harness.TrustLegs).

import (
	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// reportAtTarget sends a ReportUsage naming the call's target as its Exchange, from a client
// built with opts and the call's trust parameter.
func reportAtTarget(c harness.Call, opts ...foraconnect.ClientOption) error {
	_, err := foraconnect.NewClient("https://home.test", append(opts, roots(c)...)...).
		ReportUsage(c.T.Context(), &forav1.UsageReport{Exchange: c.Target.Host})
	return err
}

// routedReport drives the offer-derived leg: ReportUsage, routed through an injected
// endpoint resolver that fetches nothing, so the leg's own trust is the only one in
// play, with extra options on the client.
func routedReport(c harness.Call, extra ...foraconnect.ClientOption) error {
	return reportAtTarget(c, append([]foraconnect.ClientOption{
		foraconnect.WithEndpointResolver(foraconnect.FixedEndpoint{Endpoint: c.Target.URL}),
	}, extra...)...)
}

// roots is the call's trust parameter as client options: WithRootCAs when it is set,
// nothing when it is not.
func roots(c harness.Call) []foraconnect.ClientOption {
	if c.Roots == nil {
		return nil
	}
	return []foraconnect.ClientOption{foraconnect.WithRootCAs(c.Roots)}
}

// clientLegs is every leg the clients build: the home leg of each client (homeFaces),
// then the rest.
func clientLegs() []harness.Leg {
	legs := make([]harness.Leg, 0, len(homeFaces()))
	for _, face := range homeFaces() {
		legs = append(legs, harness.Leg{
			Name:      "home " + face.name,
			Path:      face.procedure,
			Unguarded: true,
			Drive:     func(c harness.Call) error { return face.call(c.T.Context(), c.Target.URL, roots(c)...) },
		})
	}
	legs = append(legs, harness.Leg{
		Name:      "home Broker identity",
		Path:      resolvers.WBADirectoryPath,
		Unguarded: true,
		Drive: func(c harness.Call) error {
			_, err := foraconnect.NewIdentifiedBrokerClient(c.T.Context(), stack.Host(c.T, c.Target.Host),
				"https://broker.test/", roots(c)...)
			return err
		},
	})
	return append(legs, offerLegs()...)
}

// offerLegs are the legs a client builds for a host another party named, and the
// delivery fetch.
func offerLegs() []harness.Leg {
	return []harness.Leg{
		{Name: "offer-derived", Path: forav1connect.ExchangeServiceReportUsageProcedure, Drive: func(c harness.Call) error {
			return routedReport(c)
		}},
		{
			Name: "offer-derived over a base transport",
			Path: forav1connect.ExchangeServiceReportUsageProcedure,
			Drive: func(c harness.Call) error {
				return routedReport(c, foraconnect.WithGuardedBaseTransport(harness.UntrustingBase(c)))
			},
		},
		{Name: "endpoint resolver", Path: helpers.WellKnownPath, Drive: func(c harness.Call) error {
			return reportAtTarget(c)
		}},
		{Name: "requirements reader", Path: helpers.WellKnownPath, Drive: func(c harness.Call) error {
			_, err := foraconnect.NewClient("https://home.test", roots(c)...).
				Register(c.T.Context(), &forav1.RegisterRequest{Exchange: c.Target.Host})
			return err
		}},
		{Name: "delivery fetch", Path: "/content", Drive: func(c harness.Call) error {
			sig := newSigningFixture(c.T)
			client := foraconnect.NewClient("https://home.test", sig.agentOptions(roots(c)...)...)
			_, err := client.Fetch(c.T.Context(), c.Target.URL+"/content")
			return err
		}},
		{Name: "entitlement client", Path: forav1connect.EntitlementServiceIssueEntitlementsProcedure, Drive: issueAtTarget},
		{Name: "renewal's fora.json read", Path: helpers.WellKnownPath, Drive: func(c harness.Call) error {
			r, err := foraconnect.NewRenewer(foraconnect.RenewerConfig{
				EntitlementKeys: resolvers.NewEntitlementKeyResolver(resolvers.EntitlementKeyResolverOptions{}),
				ClientOptions:   append(roots(c), foraconnect.WithSignatureAgent(harness.AgentDirectory)),
			})
			if err != nil {
				return err
			}
			_, err = r.Renew(c.T.Context(), c.Target.URL+"/articles/1")
			return err
		}},
	}
}

// issueAtTarget calls IssueEntitlements at the call's target, from an EntitlementClient
// built with the call's trust parameter.
func issueAtTarget(c harness.Call) error {
	client, err := foraconnect.NewEntitlementClient(stack.EntitlementEndpoint(c.T, c.Target.URL+"/"), roots(c)...)
	if err != nil {
		return err
	}
	_, err = client.IssueEntitlements(c.T.Context())
	return err
}
