// Package tlsloopback gives a test a client that trusts an in-process TLS server,
// which is how the SDK's suites reach a loopback peer.
//
// The SDK dials https only and refuses loopback addresses, and no switch turns either
// check off. A suite that drives a fetch against an httptest server therefore serves
// it with httptest.NewTLSServer and injects a client that trusts that server, through
// the same option a deployment uses to reach a private peer. Every httptest TLS server
// presents the same test certificate, so one trusting client reaches all of them.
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
