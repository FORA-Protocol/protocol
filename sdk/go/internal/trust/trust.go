// Package trust builds the base transport of every leg the SDK dials with a client
// it built itself.
//
// It is one package so the three properties those legs share are written once: no
// proxy is honoured, a caller's root pool, when one is given, is the only set of
// roots a peer's certificate chain is verified against, and a pool that holds no
// certificate is refused rather than dialled with. A client the caller injects is the
// caller's own and never passes through here.
package trust

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"time"
)

// ErrEmptyPool is the error of every request on a leg whose trust parameter is a pool
// that holds no certificate. Such a pool names no root, so no peer could be verified
// against it; the leg's constructor returns no error, so its requests carry the
// refusal instead, and none of them is dialled.
var ErrEmptyPool = errors.New("trust: the RootCAs pool holds no certificate, so no peer can be verified")

// Leg returns the round-tripper of a leg the SDK builds over base with pool as its
// trust parameter: guard applied to Transport(base, pool), or that transport itself
// when guard is nil. guard is what the leg puts over its transport, such as the SSRF
// guard. When pool is non-nil and holds no certificate, Leg returns a round-tripper
// that refuses every request with ErrEmptyPool and builds no transport. A nil pool is
// no trust parameter at all, and the leg uses the root set Transport gives it.
func Leg(base *http.Transport, pool *x509.CertPool, guard func(*http.Transport) http.RoundTripper) http.RoundTripper {
	if pool != nil && pool.Equal(x509.NewCertPool()) {
		return emptyPool{}
	}
	t := Transport(base, pool)
	if guard == nil {
		return t
	}
	return guard(t)
}

// emptyPool is the round-tripper of a leg whose trust parameter holds no certificate.
type emptyPool struct{}

func (emptyPool) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
	return nil, ErrEmptyPool
}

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
// are kept except those Harden resets; a nil pool leaves the root set as base has
// it.
//
// Transport applies no rule to an empty pool; a leg that takes a trust parameter is
// built with Leg, which refuses one.
func Transport(base *http.Transport, pool *x509.CertPool) *http.Transport {
	if base == nil {
		return fresh(pool)
	}
	t := base.Clone()
	t.Proxy = nil
	t.TLSClientConfig = Harden(t.TLSClientConfig)
	if pool != nil {
		if t.TLSClientConfig == nil {
			t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		t.TLSClientConfig.RootCAs = pool
	}
	return t
}

// Harden returns a copy of cfg that verifies its peer: InsecureSkipVerify off,
// ServerName unset (the request URL names the peer), no key log, the wall clock for
// certificate validity, and TLS 1.2 at least. Client certificates and RootCAs are
// kept. A nil cfg stays nil: net/http's own defaults already verify.
func Harden(cfg *tls.Config) *tls.Config {
	if cfg == nil {
		return nil
	}
	out := cfg.Clone()
	out.InsecureSkipVerify = false
	out.ServerName = ""
	out.KeyLogWriter = nil
	out.Time = nil
	out.MinVersion = max(out.MinVersion, tls.VersionTLS12)
	return out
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
