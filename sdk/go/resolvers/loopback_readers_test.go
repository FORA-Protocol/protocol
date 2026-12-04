package resolvers_test

// The well-known readers the in-process tests point at the suite's httptest TLS servers:
// the client that reaches them, an endpoint resolver and a requirements reader over it,
// and the answer each gives for a server running one handler. The endpoint-resolver,
// registration-requirements and shared well-known-document tests use them, so they sit
// in a file that declares no test (ADR-003 rule 5).

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/tlsloopback"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// loopbackClient is the test-only client (tlsloopback) that reaches the suite's
// httptest TLS servers. The guarded default refuses loopback, and no option turns
// that off, so these suites, written before the rule that a test never supplies a
// client to get past the guard, supply this one.
var loopbackClient = tlsloopback.Client()

// loopbackEndpointResolver is a well-known endpoint resolver that reaches the suite's
// httptest TLS servers through loopbackClient, with no timeout: the default client
// would refuse the loopback origin, and these tests exercise the fetch, the decode
// and the endpoint rule, not the guard.
func loopbackEndpointResolver() *resolvers.WellKnownEndpointResolver {
	return resolvers.NewWellKnownEndpointResolver(resolvers.WellKnownOptions{TTL: time.Hour, HTTP: loopbackClient})
}

// resolveServed is what loopbackEndpointResolver answers for the host of a loopback
// TLS server running h.
func resolveServed(t *testing.T, h http.Handler) (string, error) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	return loopbackEndpointResolver().ResolveEndpoint(context.Background(), srv.Listener.Addr().String())
}

// loopbackReader builds a reader against a loopback TLS manifest server. The default
// client is SSRF-guarded and would refuse the address, so the test supplies
// loopbackClient exactly as the endpoint-resolver tests do.
func loopbackReader(allow func(string) bool) *resolvers.WellKnownRequirementsReader {
	return resolvers.NewWellKnownRequirementsReader(resolvers.WellKnownOptions{
		HTTP:  loopbackClient,
		Allow: allow,
	})
}

// requirementsServed is what loopbackReader answers for the host of a loopback TLS
// server running h.
func requirementsServed(t *testing.T, h http.Handler) (resolvers.RegistrationRequirements, error) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	return loopbackReader(nil).ResolveRegistrationRequirements(context.Background(), srv.Listener.Addr().String())
}
