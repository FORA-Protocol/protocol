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
//   - the default endpoint resolver: ReportUsage;
//   - the default registration-requirements reader: Register;
//   - the delivery fetch: Fetch.
//
// Each leg is driven twice through the client's public verbs. Without WithRootCAs
// it trusts the system pool, so the TLS handshake fails against the test CA and the
// peer receives no request. With WithRootCAs holding the test CA it reaches the
// peer. The peer serves an Exchange manifest naming itself and answers anything
// else 404; what is asserted is whether the request arrived.

import (
	"context"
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

// clientLeg is one leg the client builds, driven through a verb.
type clientLeg struct {
	name string
	// path is the request the leg sends to the peer.
	path string
	call func(c legCall) error
}

// legCall is one call of a leg: against peer, with roots as the client's
// WithRootCAs (none when nil).
type legCall struct {
	ctx   context.Context
	t     *testing.T
	peer  *peernet.Peer
	roots []foraconnect.ClientOption
}

func TestPeerEveryClientLegTrustsOnlyItsRootCAs(t *testing.T) {
	for _, leg := range clientLegs() {
		t.Run(leg.name, func(t *testing.T) {
			var (
				origin string
				hits   atomic.Int64
			)
			handler := selfAdvertising(func() string { return origin }, http.NotFoundHandler(), nil, &hits)
			peer := peernet.Serve(t, handler)
			origin = peer.URL
			peer.Refused(t, leg.call(legCall{t.Context(), t, peer, nil}))
			roots := []foraconnect.ClientOption{foraconnect.WithRootCAs(peer.RootCAs)}
			_ = leg.call(legCall{t.Context(), t, peer, roots})
			peer.Reached(t, leg.path)
		})
	}
}

func clientLegs() []clientLeg {
	return []clientLeg{
		{"home Exchange", forav1connect.ExchangeServiceDiscoverResourcesProcedure, func(c legCall) error {
			query := &forav1.ResourceQuery{Exchange: c.peer.Host, Uris: []string{"https://publisher.test/a"}}
			_, err := foraconnect.NewClient(c.peer.URL, c.roots...).Discover(c.ctx, query)
			return err
		}},
		{"home Broker", forav1connect.BrokerServiceResolveProcedure, func(c legCall) error {
			opts := append([]foraconnect.ClientOption{foraconnect.WithRequester(testRequester())}, c.roots...)
			req := &forav1.DiscoveryRequest{Uris: []string{"https://publisher.test/a"}}
			_, err := foraconnect.NewBrokerClient(c.peer.URL, opts...).Resolve(c.ctx, req)
			return err
		}},
		{"home Catalog", forav1connect.CatalogServicePushResourcesProcedure, func(c legCall) error {
			_, err := foraconnect.NewCatalogClient(c.peer.URL, c.roots...).
				PushResources(c.ctx, &forav1.PushResourcesRequest{Exchange: c.peer.Host})
			return err
		}},
		{"home Admin", foraadminv1connect.AdminServiceSetTenantFeeRateProcedure, func(c legCall) error {
			_, err := foraconnect.NewAdminClient(c.peer.URL, c.roots...).
				SetTenantFeeRate(c.ctx, &foraadminv1.SetTenantFeeRateRequest{})
			return err
		}},
		{"offer-derived", forav1connect.ExchangeServiceReportUsageProcedure, func(c legCall) error {
			opts := append([]foraconnect.ClientOption{
				foraconnect.WithEndpointResolver(fixedEndpoint{endpoint: c.peer.URL}),
			}, c.roots...)
			_, err := foraconnect.NewClient("https://home.test", opts...).
				ReportUsage(c.ctx, &forav1.UsageReport{Exchange: c.peer.Host})
			return err
		}},
		{"endpoint resolver", helpers.WellKnownPath, func(c legCall) error {
			_, err := foraconnect.NewClient("https://home.test", c.roots...).
				ReportUsage(c.ctx, &forav1.UsageReport{Exchange: c.peer.Host})
			return err
		}},
		{"requirements reader", helpers.WellKnownPath, func(c legCall) error {
			_, err := foraconnect.NewClient("https://home.test", c.roots...).
				Register(c.ctx, &forav1.RegisterRequest{Exchange: c.peer.Host})
			return err
		}},
		{"delivery fetch", "/content", func(c legCall) error {
			sig := newSigningFixture(c.t)
			opts := append([]foraconnect.ClientOption{
				foraconnect.WithSigner(sig.signer),
				foraconnect.WithSignatureAgent("https://agent.test"),
				foraconnect.WithAgentKey(sig.pub),
			}, c.roots...)
			_, err := foraconnect.NewClient("https://home.test", opts...).Fetch(c.ctx, c.peer.URL+"/content")
			return err
		}},
	}
}
