//go:build peernet

package connect_test

// WithRootCAs on every leg the clients build themselves, against a peer whose leaf
// the run's test CA signed. The legs (the constructors in client.go, broker.go,
// catalog.go and admin.go, and the leg bases in options.go):
//
//   - the home leg of each client, when WithHTTPClient supplies no transport:
//     Client.Discover, BrokerClient.Resolve, CatalogClient.PushResources and
//     AdminClient.SetTenantFeeRate;
//   - the offer-derived leg: ReportUsage, routed through an injected endpoint
//     resolver that fetches nothing, so the leg's own trust is the only one in
//     play;
//   - the offer-derived leg over WithGuardedBaseTransport, with a base whose own
//     root set trusts nothing, so WithRootCAs must replace that root set and keep
//     the base's other TLS settings (peernet.UntrustingBase);
//   - the default endpoint resolver: ReportUsage;
//   - the default registration-requirements reader: Register;
//   - the delivery fetch: Fetch.
//
// Each leg is driven through the client's public verbs by peernet.TrustLegs.
// Without WithRootCAs it trusts the system pool, so the TLS handshake fails against
// the test CA and the peer receives no request. With WithRootCAs holding the test CA
// it reaches the peer. The peer serves an Exchange manifest naming itself and
// answers anything else 404; what is asserted is whether the request arrived. With
// WithRootCAs holding no certificate the leg refuses with trust.ErrEmptyPool before
// any dial.

import (
	"net/http"
	"sync/atomic"
	"testing"

	foraadminv1 "github.com/FORA-Protocol/protocol/gen/go/fora/admin/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/admin/v1/foraadminv1connect"
	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/peernet"
)

// leg is one leg the client builds, driven through a verb, and call one call of it.
type (
	leg  = peernet.Leg[*testing.T]
	call = peernet.Call[*testing.T]
)

func TestPeerEveryClientLegTrustsOnlyItsRootCAs(t *testing.T) {
	peernet.TrustLegs(t, selfAdvertisingPeer, clientLegs())
}

// selfAdvertisingPeer serves an Exchange manifest naming the peer itself and answers
// anything else 404.
func selfAdvertisingPeer(peer *peernet.Peer) http.Handler {
	var hits atomic.Int64
	return selfAdvertising(func() string { return peer.URL }, http.NotFoundHandler(), nil, &hits)
}

// reportUsage drives the offer-derived leg: ReportUsage, routed through an injected
// endpoint resolver that fetches nothing, so the leg's own trust is the only one in
// play, with extra options on the client.
func reportUsage(c call, extra ...foraconnect.ClientOption) error {
	opts := append([]foraconnect.ClientOption{
		foraconnect.WithEndpointResolver(fixedEndpoint{endpoint: c.Peer.URL}),
	}, extra...)
	_, err := foraconnect.NewClient("https://home.test", append(opts, roots(c)...)...).
		ReportUsage(c.T.Context(), &forav1.UsageReport{Exchange: c.Peer.Host})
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
		{Name: "home Exchange", Path: forav1connect.ExchangeServiceDiscoverResourcesProcedure, Drive: func(c call) error {
			query := &forav1.ResourceQuery{Exchange: c.Peer.Host, Uris: []string{"https://publisher.test/a"}}
			_, err := foraconnect.NewClient(c.Peer.URL, roots(c)...).Discover(c.T.Context(), query)
			return err
		}},
		{Name: "home Broker", Path: forav1connect.BrokerServiceResolveProcedure, Drive: func(c call) error {
			opts := append([]foraconnect.ClientOption{foraconnect.WithRequester(testRequester())}, roots(c)...)
			req := &forav1.DiscoveryRequest{Uris: []string{"https://publisher.test/a"}}
			_, err := foraconnect.NewBrokerClient(c.Peer.URL, opts...).Resolve(c.T.Context(), req)
			return err
		}},
		{Name: "home Catalog", Path: forav1connect.CatalogServicePushResourcesProcedure, Drive: func(c call) error {
			_, err := foraconnect.NewCatalogClient(c.Peer.URL, roots(c)...).
				PushResources(c.T.Context(), &forav1.PushResourcesRequest{Exchange: c.Peer.Host})
			return err
		}},
		{Name: "home Admin", Path: foraadminv1connect.AdminServiceSetTenantFeeRateProcedure, Drive: func(c call) error {
			_, err := foraconnect.NewAdminClient(c.Peer.URL, roots(c)...).
				SetTenantFeeRate(c.T.Context(), &foraadminv1.SetTenantFeeRateRequest{})
			return err
		}},
		{Name: "offer-derived", Path: forav1connect.ExchangeServiceReportUsageProcedure, Drive: func(c call) error {
			return reportUsage(c)
		}},
		{
			Name: "offer-derived over a base transport",
			Path: forav1connect.ExchangeServiceReportUsageProcedure,
			Drive: func(c call) error {
				return reportUsage(c, foraconnect.WithGuardedBaseTransport(peernet.UntrustingBase(c)))
			},
		},
		{Name: "endpoint resolver", Path: helpers.WellKnownPath, Drive: func(c call) error {
			_, err := foraconnect.NewClient("https://home.test", roots(c)...).
				ReportUsage(c.T.Context(), &forav1.UsageReport{Exchange: c.Peer.Host})
			return err
		}},
		{Name: "requirements reader", Path: helpers.WellKnownPath, Drive: func(c call) error {
			_, err := foraconnect.NewClient("https://home.test", roots(c)...).
				Register(c.T.Context(), &forav1.RegisterRequest{Exchange: c.Peer.Host})
			return err
		}},
		{Name: "delivery fetch", Path: "/content", Drive: func(c call) error {
			sig := newSigningFixture(c.T)
			opts := append([]foraconnect.ClientOption{
				foraconnect.WithSigner(sig.signer),
				foraconnect.WithSignatureAgent("https://agent.test"),
				foraconnect.WithAgentKey(sig.pub),
			}, roots(c)...)
			_, err := foraconnect.NewClient("https://home.test", opts...).Fetch(c.T.Context(), c.Peer.URL+"/content")
			return err
		}},
	}
}
