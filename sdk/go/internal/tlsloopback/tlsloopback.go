// Package tlsloopback gives a test an unguarded client that trusts every in-process
// httptest TLS server. It is not how a deployment reaches a peer.
//
// The SDK's guarded clients dial https only and refuse loopback addresses, and no
// switch turns either check off. The resolver suites written before the rule that
// our tests never supply a client to get past the guard still reach their httptest
// TLS servers by supplying this client. No new test uses it: a test that needs a
// live peer is a peer test (internal/peernet). Every httptest TLS server presents
// the same test certificate, so one trusting client reaches all of them.
//
// It is test support, imported only by _test.go files. Like vectorio it takes no
// *testing.T: a non-test package that imports testing registers the -test.* flags on
// every binary that links it.
package tlsloopback

import (
	"crypto/x509"
	"net/http"
	"net/http/httptest"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/trust"
)

// Client returns a new unguarded client that trusts every httptest TLS server and no
// other root. The certificate is read from a throwaway server that is closed before
// Client returns. The client is built from that certificate alone, on the SDK's own
// transport, so it keeps none of the throwaway server's dial settings: httptest's own
// client sends every example.com name to that server's address, which is closed.
func Client() *http.Client {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return &http.Client{Transport: trust.Transport(nil, pool)}
}
