package harness

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"testing"
)

// BaseOption configures GuardedBase.
type BaseOption func(*baseSettings)

type baseSettings struct {
	roots     *x509.CertPool
	proxy     string
	dialTLS   bool
	legacyTLS bool
}

// BaseRoots gives the base transport a TLS configuration whose root set is pool.
func BaseRoots(pool *x509.CertPool) BaseOption {
	return func(s *baseSettings) { s.roots = pool }
}

// BaseProxy gives the base transport a proxy function that answers the address proxy
// for every request.
func BaseProxy(proxy string) BaseOption {
	return func(s *baseSettings) { s.proxy = proxy }
}

// BaseTLSDialer gives the base transport a TLS dialer of its own (DialTLSContext). The
// SDK must never call it: net/http prefers a transport's own TLS dialer over the guarded
// dial on https, so a leg that honoured it would take the dial past the address check.
// The dialer fails the test when called, and refuses the dial.
func BaseTLSDialer() BaseOption {
	return func(s *baseSettings) { s.dialTLS = true }
}

// BaseLegacyTLSDialer is BaseTLSDialer for the transport's older dialer field (DialTLS).
func BaseLegacyTLSDialer() BaseOption {
	return func(s *baseSettings) { s.legacyTLS = true }
}

// errBaseDialled is what a base transport's own dialer returns when the SDK calls it.
var errBaseDialled = errors.New("harness: the base transport's own TLS dialer was called")

// GuardedBase returns the base transport a caller hands the SDK's option to take one
// (foraconnect.WithGuardedBaseTransport), built from opts. With none it is an empty
// transport.
func GuardedBase(tb testing.TB, opts ...BaseOption) *http.Transport {
	tb.Helper()
	var cfg baseSettings
	for _, opt := range opts {
		opt(&cfg)
	}
	base := &http.Transport{}
	if cfg.legacyTLS {
		base = &http.Transport{DialTLS: func(string, string) (net.Conn, error) {
			tb.Errorf("%v", errBaseDialled)
			return nil, errBaseDialled
		}}
	}
	if cfg.roots != nil {
		base.TLSClientConfig = trusting(cfg.roots)
	}
	if cfg.proxy != "" {
		u, err := url.Parse(cfg.proxy)
		if err != nil {
			tb.Fatalf("harness: parse the proxy address %q: %v", cfg.proxy, err)
		}
		base.Proxy = http.ProxyURL(u)
	}
	if cfg.dialTLS {
		base.DialTLSContext = func(context.Context, string, string) (net.Conn, error) {
			tb.Errorf("%v", errBaseDialled)
			return nil, errBaseDialled
		}
	}
	return base
}
