package connect_test

// The legs whose fallback was http.DefaultTransport start from the SDK's own
// transport instead: the signing transport's nil base, the clients' home leg when
// WithHTTPClient supplies no transport, and WellKnownKeyResolver's default client.
// Another package that changes the certificate checks of that global must not change
// them for any of them: an origin whose certificate chains to no root they trust is still
// refused, though the global trusts it, and receives no request. NewGuardedTransport's
// nil base is a fourth leg of that kind; this test does not drive it.
//
// The test changes a process-wide value (harness.TrustOnDefaultTransport), so it must not
// run in parallel.

import (
	"net/http"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

func TestDefaultLegsIgnoreTheGlobalTransport(t *testing.T) {
	// The peer's certificate chains to the run's test CA, which no leg trusts here:
	// each leg must refuse it, though the global transport would accept it.
	srv := harness.NewPeer(t)
	harness.TrustOnDefaultTransport(t, srv.Target)

	for name, call := range defaultLegs(srv.URL) {
		t.Run(name, func(t *testing.T) {
			srv.Untrusted(t, call(t))
		})
	}
}

// defaultLegs are the legs the test drives at origin, each through its public API.
func defaultLegs(origin string) map[string]func(t *testing.T) error {
	return map[string]func(t *testing.T) error{
		"signing transport, nil base": func(t *testing.T) error { return signWithNilBase(t, origin+"/signed") },
		"home leg": func(t *testing.T) error {
			query := &forav1.ResourceQuery{Exchange: "home.test", Uris: []string{"https://publisher.test/a"}}
			_, err := foraconnect.NewClient(origin).Discover(t.Context(), query)
			return err
		},
		"WellKnownKeyResolver default": func(t *testing.T) error {
			_, err := resolvers.NewWellKnownKeyResolver(origin+"/jwks.json", resolvers.WellKnownOptions{}).
				Resolve(t.Context(), "kid")
			return err
		},
	}
}

// signWithNilBase sends one GET to url through core.SigningTransportFor with a nil base.
func signWithNilBase(t *testing.T, url string) error {
	t.Helper()
	priv := harness.Key(t, "nil-base-signer").Private
	rt, err := core.SigningTransportFor(priv, harness.AgentDirectory, nil)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := rt.RoundTrip(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	return err
}
