// Package trustlegs holds the Go SDK's trust-leg inventory types: a leg is one client
// or transport the SDK builds itself, with its trust parameter (the RootCAs fields and
// connect.WithRootCAs), driven through the SDK's public API.
//
// Each test package declares its legs once, in a _test.go file that both builds read,
// and two drivers run that one table: KeepGuard in process, at a loopback origin, and
// peernet.TrustLegs in the peer suite, at a live peer. This package does not import
// the peer harness (peernet), so a test file that imports it is not a peer test file
// and runs in the ordinary `go test` build.
//
// It is test support: only _test.go files and the peer harness (peernet), itself test
// support, import it, so no SDK build links it. Like peernet it does not import
// testing: its drivers take the few methods of testing.TB they use.
package trustlegs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"sync/atomic"
)

// TB is the part of testing.TB that the trust-leg drivers and the peer harness use.
type TB interface {
	Helper()
	Errorf(format string, args ...any)
	Fatalf(format string, args ...any)
	Cleanup(f func())
	Context() context.Context
}

// Runner is the part of *testing.T that a driver uses to run one subtest per leg.
type Runner[T any] interface {
	TB
	Run(name string, f func(T)) bool
}

// Leg is one leg the SDK builds, as a trust test drives it.
type Leg[T any] struct {
	// Name names the leg's subtest.
	Name string
	// Path is the path of a request the leg sends to its target.
	Path string
	// Drive drives the leg through the SDK's public API.
	Drive func(c Call[T]) error
	// RootsInOwnBase marks a leg that carries the roots in a base transport the test
	// builds itself, not through the SDK's trust parameter. The empty-pool rule covers
	// the parameter only, so KeepGuard does not drive such a leg with an empty pool.
	RootsInOwnBase bool
	// Unguarded marks a leg the SDK builds without the SSRF guard by design: a
	// client's home leg, which dials the base URL its caller configured, and the
	// WellKnownKeyResolver, which fetches one URL its operator chose. Every other leg
	// dials a host another party named, under the guard.
	Unguarded bool
}

// Target is the server a leg is driven at.
type Target struct {
	// URL is the target's origin, https://<host>.
	URL string
	// Host is the target's host and port: what an offer's exchange field or a
	// bare-domain face takes.
	Host string
	// RootCAs holds the roots the target's certificate chains to: the value of the
	// trust parameter that makes a leg trust this target.
	RootCAs *x509.CertPool
}

// Call is one call of a leg.
type Call[T any] struct {
	// T is the leg's subtest.
	T T
	// Target is the server the leg is driven at.
	Target Target
	// Roots is the leg's trust parameter: nil sets none, so the leg trusts the system
	// pool.
	Roots *x509.CertPool
}

// UntrustingBase is a caller's base transport for the call c, whose TLSClientConfig
// holds an empty root set and a VerifyConnection callback of its own. A leg built over
// it refuses every server unless the trust parameter replaces that root set. The SDK
// documents that the parameter replaces only the root set and keeps the base's other
// TLS settings. So when c's roots are its target's own (Target.RootCAs), the leg
// completes a verified handshake with the target, and the test fails at its end
// unless the callback ran: a leg that rebuilt the TLS settings with only the pool
// would reach the target without it.
func UntrustingBase[T TB](c Call[T]) *http.Transport {
	var verified atomic.Bool
	// Only roots that verify the target lead to a completed handshake, where the
	// callback runs. Other roots fail verification first, an empty pool is refused
	// before any dial, and a guarded leg refuses a target the guard blocks before it
	// dials.
	if c.Roots != nil && c.Roots.Equal(c.Target.RootCAs) {
		c.T.Cleanup(func() {
			if !verified.Load() {
				c.T.Errorf("trustlegs: the base transport's VerifyConnection never ran, so the leg dropped " +
					"the base's TLS settings instead of replacing only its root set")
			}
		})
	}
	return &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs:    x509.NewCertPool(),
		MinVersion: tls.VersionTLS12,
		VerifyConnection: func(tls.ConnectionState) error {
			verified.Store(true)
			return nil
		},
	}}
}
