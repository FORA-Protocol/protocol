package harness

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"testing"
)

// Doer is what a GET needs of a client: the SDK's own clients and the clients of OwnClient
// satisfy it, so a test hands one over without naming the client type.
type Doer interface {
	Do(*http.Request) (*http.Response, error)
}

// Status sends a GET for target through client, closes the body and returns the final
// status. A transport failure is returned as the error, with status 0.
func Status(tb testing.TB, client Doer, target string) (int, error) {
	tb.Helper()
	req, err := http.NewRequestWithContext(tb.Context(), http.MethodGet, target, http.NoBody)
	if err != nil {
		tb.Fatalf("harness: new request: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	if err := resp.Body.Close(); err != nil {
		tb.Fatalf("harness: close the body: %v", err)
	}
	return resp.StatusCode, nil
}

// StatusOver is Status through a client that sends over rt, for a transport the SDK built.
func StatusOver(tb testing.TB, rt http.RoundTripper, target string) (int, error) {
	tb.Helper()
	return Status(tb, ClientOver(tb, rt), target)
}

// DialingBase is a base transport that dials every https connection through its own TLS
// dialers, DialTLSContext and DialTLS, verifying against roots, and whose TLS settings
// carry roots too: what a guard built over it must replace the dialers of and keep the
// settings of.
func DialingBase(roots *x509.CertPool) *http.Transport {
	cfg := trusting(roots)
	return &http.Transport{
		TLSClientConfig: cfg,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&tls.Dialer{Config: cfg}).DialContext(ctx, network, addr)
		},
		DialTLS: func(network, addr string) (net.Conn, error) {
			return (&tls.Dialer{Config: cfg}).DialContext(context.Background(), network, addr)
		},
	}
}

// Get sends a GET for path at the call's target through client, and returns the transport
// error, if any: the status is not the verdict of a trust or guard test.
func (c Call) Get(client Doer, path string) error {
	c.T.Helper()
	_, err := Status(c.T, client, c.Target.URLFor(path))
	return err
}

// GetOver is Get over a transport the SDK built.
func (c Call) GetOver(rt http.RoundTripper, path string) error {
	c.T.Helper()
	_, err := StatusOver(c.T, rt, c.Target.URLFor(path))
	return err
}
