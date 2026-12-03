package connect_test

// The legs whose fallback was http.DefaultTransport start from the SDK's own
// transport instead: the signing transport's nil base, the clients' home leg when
// WithHTTPClient supplies no transport, and WellKnownKeyResolver's default client.
// Another package that turns certificate checks off on that global must not turn
// them off on any of them: a self-signed origin is still refused for its
// certificate, and receives no request. NewGuardedTransport's nil base under
// SKIP_SSRF is the fourth such leg. This test does not drive it: driving it means
// setting SKIP_SSRF, and no new test may depend on that variable.
//
// The test changes a process-wide value, so it must not run in parallel.

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

func TestDefaultLegsIgnoreTheGlobalTransport(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	global, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		t.Fatalf("http.DefaultTransport is %T, want *http.Transport", http.DefaultTransport)
	}
	saved := global.TLSClientConfig
	global.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	t.Cleanup(func() { global.TLSClientConfig = saved })

	for name, call := range defaultLegs(srv.URL) {
		t.Run(name, func(t *testing.T) {
			hits.Store(0)
			err := call(t)
			var unknown x509.UnknownAuthorityError
			if !errors.As(err, &unknown) {
				t.Fatalf("err = %v, want the self-signed certificate refused (x509.UnknownAuthorityError)", err)
			}
			if n := hits.Load(); n != 0 {
				t.Fatalf("the origin received %d requests, want none", n)
			}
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
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	rt, err := core.SigningTransportFor(priv, vectorio.AgentDirectory, nil)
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
