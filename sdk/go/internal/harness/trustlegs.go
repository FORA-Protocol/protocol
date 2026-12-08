package harness

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"sync/atomic"
	"testing"
)

// Leg is one leg the SDK builds, as a trust test drives it. One table of legs per SDK
// package is driven twice: in process by stack.KeepGuard, at a blocked address, and on the peer
// network by TrustLegs, at a peer.
type Leg struct {
	// Name names the leg's subtest.
	Name string
	// Path is the path of a request the leg sends to its target.
	Path string
	// Drive drives the leg through the SDK's public API.
	Drive func(c Call) error
	// RootsInOwnBase marks a leg that carries the roots in a base transport the test
	// builds itself, not through the SDK's trust parameter. The empty-pool rule covers
	// the parameter only, so stack.KeepGuard does not drive such a leg with an empty pool.
	RootsInOwnBase bool
	// Unguarded marks a leg the SDK builds without the SSRF guard by design: a
	// client's home leg, which dials the base URL its caller configured, and the
	// WellKnownKeyResolver, which fetches one URL its operator chose. Every other leg
	// dials a host another party named, under the guard.
	Unguarded bool
}

// Call is one call of a leg.
type Call struct {
	// T is the leg's subtest.
	T *testing.T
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
// TLS settings. So when c's roots are its target's own (Target.Trust), the leg
// completes a verified handshake with the target, and the test fails at its end
// unless the callback ran: a leg that rebuilt the TLS settings with only the pool
// would reach the target without it.
func UntrustingBase(c Call) *http.Transport {
	var verified atomic.Bool
	// Only roots that verify the target lead to a completed handshake, where the
	// callback runs. Other roots fail verification first, an empty pool is refused
	// before any dial, and a guarded leg refuses a target the guard blocks before it
	// dials.
	if c.Roots != nil && c.Roots.Equal(c.Target.Trust) {
		c.T.Cleanup(func() {
			if !verified.Load() {
				c.T.Errorf("harness: the base transport's VerifyConnection never ran, so the leg dropped " +
					"the base's TLS settings instead of replacing only its root set")
			}
		})
	}
	cfg := trusting(x509.NewCertPool())
	cfg.VerifyConnection = func(tls.ConnectionState) error {
		verified.Store(true)
		return nil
	}
	return &http.Transport{TLSClientConfig: cfg}
}

// TrustLegs runs the private-CA cases of each leg, in a subtest named for it, against a
// fresh peer that setup configures. Without the trust parameter the leg's TLS check
// refuses the test CA, so no request reaches the peer (Peer.Untrusted). With the
// parameter set to the test CA, the peer receives a request for the leg's Path
// (Peer.Reached), whatever the leg then returns. The case of a pool that holds no
// certificate needs no peer, so stack.KeepGuard drives it in process. The proxy variables name
// a listener of the harness's own (watchProxy) throughout, and neither the first nor the
// second case may connect to it: no leg the SDK builds takes a proxy from the
// environment. Before the first leg, the listener's canary shows that a transport which
// does take one reaches it.
func TrustLegs(t *testing.T, setup func(*Peer), legs []Leg) {
	t.Helper()
	proxy, err := watchProxy()
	if err != nil {
		t.Fatalf("harness: %v", err)
	}
	for _, leg := range legs {
		t.Run(leg.Name, func(t *testing.T) {
			peer := NewPeer(t)
			setup(peer)
			drive := func(roots *x509.CertPool) error {
				return leg.Drive(Call{T: t, Target: peer.Target, Roots: roots})
			}
			err := proxy.unused(t, func() error { return drive(nil) })
			peer.Untrusted(t, err)
			err = proxy.unused(t, func() error { return drive(peer.Trust) })
			peer.Reached(t, leg.Path, err)
		})
	}
}
