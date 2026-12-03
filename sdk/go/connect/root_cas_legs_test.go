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
	"testing"

	foraadminv1 "github.com/FORA-Protocol/protocol/gen/go/fora/admin/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/admin/v1/foraadminv1connect"
	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/trustlegs"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// leg is one leg the client builds, driven through a verb, and call one call of it.
type (
	leg  = trustlegs.Leg[*testing.T]
	call = trustlegs.Call[*testing.T]
)

// routedReport drives the offer-derived leg: ReportUsage, routed through an injected
// endpoint resolver that fetches nothing, so the leg's own trust is the only one in
// play, with extra options on the client.
func routedReport(c call, extra ...foraconnect.ClientOption) error {
	opts := append([]foraconnect.ClientOption{
		foraconnect.WithEndpointResolver(fixedEndpoint{endpoint: c.Target.URL}),
	}, extra...)
	_, err := foraconnect.NewClient("https://home.test", append(opts, roots(c)...)...).
		ReportUsage(c.T.Context(), &forav1.UsageReport{Exchange: c.Target.Host})
	return err
}

// roots is the call's trust parameter as client options: WithRootCAs when it is set,
// nothing when it is not.
func roots(c call) []foraconnect.ClientOption {
	if c.Roots == nil {
		return nil
	}
	return []foraconnect.ClientOption{foraconnect.WithRootCAs(c.Roots)}
}

func clientLegs() []leg {
	return []leg{
		{
			Name:      "home Exchange",
			Path:      forav1connect.ExchangeServiceDiscoverResourcesProcedure,
			Unguarded: true,
			Drive: func(c call) error {
				query := &forav1.ResourceQuery{Exchange: c.Target.Host, Uris: []string{"https://publisher.test/a"}}
				_, err := foraconnect.NewClient(c.Target.URL, roots(c)...).Discover(c.T.Context(), query)
				return err
			},
		},
		{
			Name:      "home Broker",
			Path:      forav1connect.BrokerServiceResolveProcedure,
			Unguarded: true,
			Drive: func(c call) error {
				opts := append([]foraconnect.ClientOption{foraconnect.WithRequester(vectorio.Requester())}, roots(c)...)
				req := &forav1.DiscoveryRequest{Uris: []string{"https://publisher.test/a"}}
				_, err := foraconnect.NewBrokerClient(c.Target.URL, opts...).Resolve(c.T.Context(), req)
				return err
			},
		},
		{
			Name:      "home Catalog",
			Path:      forav1connect.CatalogServicePushResourcesProcedure,
			Unguarded: true,
			Drive: func(c call) error {
				_, err := foraconnect.NewCatalogClient(c.Target.URL, roots(c)...).
					PushResources(c.T.Context(), &forav1.PushResourcesRequest{Exchange: c.Target.Host})
				return err
			},
		},
		{
			Name:      "home Admin",
			Path:      foraadminv1connect.AdminServiceSetTenantFeeRateProcedure,
			Unguarded: true,
			Drive: func(c call) error {
				_, err := foraconnect.NewAdminClient(c.Target.URL, roots(c)...).
					SetTenantFeeRate(c.T.Context(), &foraadminv1.SetTenantFeeRateRequest{})
				return err
			},
		},
		{Name: "offer-derived", Path: forav1connect.ExchangeServiceReportUsageProcedure, Drive: func(c call) error {
			return routedReport(c)
		}},
		{
			Name: "offer-derived over a base transport",
			Path: forav1connect.ExchangeServiceReportUsageProcedure,
			Drive: func(c call) error {
				return routedReport(c, foraconnect.WithGuardedBaseTransport(trustlegs.UntrustingBase(c)))
			},
		},
		{Name: "endpoint resolver", Path: helpers.WellKnownPath, Drive: func(c call) error {
			_, err := foraconnect.NewClient("https://home.test", roots(c)...).
				ReportUsage(c.T.Context(), &forav1.UsageReport{Exchange: c.Target.Host})
			return err
		}},
		{Name: "requirements reader", Path: helpers.WellKnownPath, Drive: func(c call) error {
			_, err := foraconnect.NewClient("https://home.test", roots(c)...).
				Register(c.T.Context(), &forav1.RegisterRequest{Exchange: c.Target.Host})
			return err
		}},
		{Name: "delivery fetch", Path: "/content", Drive: func(c call) error {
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
