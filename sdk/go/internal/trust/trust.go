// Package trust builds the base transport of every leg the SDK dials with a client
// it built itself.
//
// It is one function so the two properties those legs share are written once: no
// proxy is taken from the environment, and a caller's root pool, when one is given,
// is the only set of roots a peer's certificate chain is verified against. A client
// the caller injects is the caller's own and never passes through here.
package trust

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
)

// Transport returns a fresh transport for a leg the SDK builds: a clone of base, or
// of http.DefaultTransport's settings when base is nil, with Proxy set to nil, so no
// proxy variable from the environment is honoured.
//
// A non-nil pool replaces the root set the TLS handshake verifies the peer's chain
// against; the rest of base's TLSClientConfig is kept. A nil pool leaves the root
// set as base has it, which for a fresh transport is the runtime's system pool.
//
// base is never mutated. When http.DefaultTransport has been replaced by something
// other than an *http.Transport, a zero transport is the starting point instead.
func Transport(base *http.Transport, pool *x509.CertPool) *http.Transport {
	if base == nil {
		base = defaultTransport()
	}
	t := base.Clone()
	t.Proxy = nil
	if pool != nil {
		if t.TLSClientConfig == nil {
			t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		t.TLSClientConfig.RootCAs = pool
	}
	return t
}

// defaultTransport returns the transport whose settings a fresh leg starts from.
func defaultTransport() *http.Transport {
	if d, ok := http.DefaultTransport.(*http.Transport); ok {
		return d
	}
	return &http.Transport{}
}
