package connect_test

// The trust parameter, WithRootCAs, on every leg the clients build themselves (the
// constructors in client.go, broker.go, catalog.go and admin.go, and the leg bases in
// options.go):
//
//   - the home leg of each client, when WithHTTPClient supplies no transport:
//     Client.Discover, BrokerClient.Resolve, CatalogClient.PushResources and
//     AdminClient.SetTenantFeeRate. The home leg dials the base URL its caller
//     configured, so it is built without the SSRF guard (Unguarded);
//   - the offer-derived leg: ReportUsage, routed through an injected endpoint
//     resolver that fetches nothing, so the leg's own trust is the only one in
//     play;
//   - the offer-derived leg over WithGuardedBaseTransport, with a base whose own
//     root set trusts nothing, so WithRootCAs must replace that root set and keep
//     the base's other TLS settings (trustlegs.UntrustingBase);
//   - the default endpoint resolver: ReportUsage;
//   - the default registration-requirements reader: Register;
//   - the delivery fetch: Fetch.
//
// Two tests drive this one table: TestEveryClientLegKeepsTheGuardUnderRootCAs in
// process (trustlegs.KeepGuard), and TestPeerEveryClientLegTrustsOnlyItsRootCAs in
// the peer suite (peernet.TrustLegs).

import (
	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/trustlegs"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// reportTo sends a ReportUsage naming the call's target as its Exchange, from a client
// built with opts and the call's trust parameter.
func reportTo(c trustlegs.Call, opts ...foraconnect.ClientOption) error {
	_, err := foraconnect.NewClient("https://home.test", append(opts, roots(c)...)...).
		ReportUsage(c.T.Context(), &forav1.UsageReport{Exchange: c.Target.Host})
	return err
}

// routedReport drives the offer-derived leg: ReportUsage, routed through an injected
// endpoint resolver that fetches nothing, so the leg's own trust is the only one in
// play, with extra options on the client.
func routedReport(c trustlegs.Call, extra ...foraconnect.ClientOption) error {
	return reportTo(c, append([]foraconnect.ClientOption{
		foraconnect.WithEndpointResolver(fixedEndpoint{endpoint: c.Target.URL}),
	}, extra...)...)
}

// roots is the call's trust parameter as client options: WithRootCAs when it is set,
// nothing when it is not.
func roots(c trustlegs.Call) []foraconnect.ClientOption {
	if c.Roots == nil {
		return nil
	}
	return []foraconnect.ClientOption{foraconnect.WithRootCAs(c.Roots)}
}

// clientLegs is every leg the clients build: the home leg of each client (homeFaces),
// then the rest.
func clientLegs() []trustlegs.Leg {
	legs := make([]trustlegs.Leg, 0, len(homeFaces()))
	for _, face := range homeFaces() {
		legs = append(legs, trustlegs.Leg{
			Name:      "home " + face.name,
			Path:      face.procedure,
			Unguarded: true,
			Drive:     func(c trustlegs.Call) error { return face.call(c.T.Context(), c.Target.URL, roots(c)...) },
		})
	}
	return append(legs, offerLegs()...)
}

// offerLegs are the legs a client builds for a host another party named, and the
// delivery fetch.
func offerLegs() []trustlegs.Leg {
	return []trustlegs.Leg{
		{Name: "offer-derived", Path: forav1connect.ExchangeServiceReportUsageProcedure, Drive: func(c trustlegs.Call) error {
			return routedReport(c)
		}},
		{
			Name: "offer-derived over a base transport",
			Path: forav1connect.ExchangeServiceReportUsageProcedure,
			Drive: func(c trustlegs.Call) error {
				return routedReport(c, foraconnect.WithGuardedBaseTransport(trustlegs.UntrustingBase(c)))
			},
		},
		{Name: "endpoint resolver", Path: helpers.WellKnownPath, Drive: func(c trustlegs.Call) error {
			return reportTo(c)
		}},
		{Name: "requirements reader", Path: helpers.WellKnownPath, Drive: func(c trustlegs.Call) error {
			_, err := foraconnect.NewClient("https://home.test", roots(c)...).
				Register(c.T.Context(), &forav1.RegisterRequest{Exchange: c.Target.Host})
			return err
		}},
		{Name: "delivery fetch", Path: "/content", Drive: func(c trustlegs.Call) error {
			sig := newSigningFixture(c.T)
			opts := append([]foraconnect.ClientOption{
				foraconnect.WithSigner(sig.signer),
				foraconnect.WithSignatureAgent(vectorio.AgentDirectory),
				foraconnect.WithAgentKey(sig.pub),
			}, roots(c)...)
			_, err := foraconnect.NewClient("https://home.test", opts...).Fetch(c.T.Context(), c.Target.URL+"/content")
			return err
		}},
	}
}
