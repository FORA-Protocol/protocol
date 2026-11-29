// Package trust builds the base transport of every leg the SDK dials with a client
// it built itself.
//
// It is one function so the two properties those legs share are written once: no
// proxy is honoured, and a caller's root pool, when one is given, is the only set of
// roots a peer's certificate chain is verified against. A client the caller injects
// is the caller's own and never passes through here.
package trust

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"time"
)

// Transport returns a fresh transport for a leg the SDK builds, with Proxy set to
// nil, so no proxy is honoured: neither one from the environment nor one set on base.
//
// When base is nil, the transport is built from the SDK's own settings (see
// fresh), never from http.DefaultTransport, so another package that changes the
// process-wide default (InsecureSkipVerify, a root set, a proxy) changes nothing
// here. Its TLSClientConfig is new and carries only pool, so a nil pool means the
// runtime's system pool and the standard verification.
//
// When base is non-nil, it is cloned and base itself is never mutated. A non-nil
// pool replaces the root set of the clone's TLSClientConfig, whose other settings
// are kept; a nil pool leaves the root set as base has it.
func Transport(base *http.Transport, pool *x509.CertPool) *http.Transport {
	if base == nil {
		return fresh(pool)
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

// fresh is the SDK's own base transport: the dial, connection-pool and timeout
// values net/http gives http.DefaultTransport, written out here so that they are
// read from no global. Proxy is left nil.
func fresh(pool *x509.CertPool) *http.Transport {
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool},
	}
}
