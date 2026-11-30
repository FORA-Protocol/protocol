package connect_test

// WithRootCAs given a pool that holds no certificate: the client's constructor
// returns no error, so each leg it builds from the pool refuses every request with
// an error that names the empty pool, before any dial. One verb per place the
// client builds a leg from the pool: the home leg (Discover) and the offer-derived
// leg (ReportUsage, through an injected endpoint resolver that fetches nothing). The
// delivery fetch, the endpoint resolver and the requirements reader are built in
// package resolvers, whose own test covers them. The host is reserved and never
// resolves, so a leg that dialled would fail for another reason.

import (
	"crypto/x509"
	"errors"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/trust"
)

func TestEveryClientLegRefusesAnEmptyRootCAsPool(t *testing.T) {
	t.Parallel()
	const origin = "https://peer.test"
	for name, call := range map[string]func(t *testing.T, root foraconnect.ClientOption) error{
		"home leg": func(t *testing.T, root foraconnect.ClientOption) error {
			query := &forav1.ResourceQuery{Exchange: "peer.test", Uris: []string{"https://publisher.test/a"}}
			_, err := foraconnect.NewClient(origin, root).Discover(t.Context(), query)
			return err
		},
		"offer-derived leg": func(t *testing.T, root foraconnect.ClientOption) error {
			_, err := foraconnect.NewClient("https://home.test", root,
				foraconnect.WithEndpointResolver(fixedEndpoint{endpoint: origin}),
			).ReportUsage(t.Context(), &forav1.UsageReport{Exchange: "peer.test"})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := call(t, foraconnect.WithRootCAs(x509.NewCertPool())); !errors.Is(err, trust.ErrEmptyPool) {
				t.Fatalf("err = %v, want the empty pool refused (%v)", err, trust.ErrEmptyPool)
			}
		})
	}
}
