package peernet

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"sync/atomic"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/trust"
)

// Leg is one leg the SDK builds, as a private-CA test drives it.
type Leg[T any] struct {
	// Name names the leg's subtest.
	Name string
	// Path is the path of a request the leg sends to the peer.
	Path string
	// Drive drives the leg through the SDK's public API.
	Drive func(c Call[T]) error
	// RootsInOwnBase marks a leg that carries the roots in a base transport the test
	// builds itself, not through the SDK's trust parameter. The empty-pool rule covers
	// the parameter only, so TrustLegs drives such a leg in the first two cases alone.
	RootsInOwnBase bool
}

// Call is one call of a leg.
type Call[T any] struct {
	// T is the leg's subtest.
	T T
	// Peer is the peer the leg is driven at.
	Peer *Peer
	// Roots is the leg's trust parameter: nil sets none, so the leg trusts the system
	// pool.
	Roots *x509.CertPool
}

// Runner is the part of *testing.T that TrustLegs uses.
type Runner[T any] interface {
	TB
	Run(name string, f func(T)) bool
}

// TrustLegs runs the private-CA cases of each leg, in a subtest named for it, against
// a fresh peer serving handler(peer). Without the trust parameter the leg's TLS check
// refuses the test CA, so no request reaches the peer (Peer.Refused). With the
// parameter set to the test CA, the peer receives a request for the leg's Path
// (Peer.Reached), whatever the leg then returns. With the parameter set to a pool
// that holds no certificate, the leg refuses the request with trust.ErrEmptyPool and
// the peer receives nothing: an empty pool is never read as the system pool. The
// proxy variables name a listener of the harness's own (watchProxy) throughout, and
// neither the first nor the second case may connect to it: no leg the SDK builds
// takes a proxy from the environment. Before the first leg, the listener's canary
// shows that a transport which does take one reaches it.
func TrustLegs[T Runner[T]](t T, handler func(*Peer) http.Handler, legs []Leg[T]) {
	t.Helper()
	proxy, err := watchProxy()
	if err != nil {
		t.Fatalf("peernet: %v", err)
	}
	for _, leg := range legs {
		t.Run(leg.Name, func(t T) {
			peer := Serve(t, handler)
			err := proxy.unused(t, func() error { return leg.Drive(Call[T]{T: t, Peer: peer}) })
			peer.Refused(t, err)
			err = proxy.unused(t, func() error { return leg.Drive(Call[T]{T: t, Peer: peer, Roots: peer.RootCAs}) })
			peer.Reached(t, leg.Path, err)
			if leg.RootsInOwnBase {
				return
			}
			before := len(peer.Paths())
			err = leg.Drive(Call[T]{T: t, Peer: peer, Roots: x509.NewCertPool()})
			if !errors.Is(err, trust.ErrEmptyPool) {
				t.Fatalf("peernet: with an empty pool, err = %v, want %v", err, trust.ErrEmptyPool)
			}
			if paths := peer.Paths(); len(paths) != before {
				t.Fatalf("peernet: with an empty pool the peer received %v, want nothing", paths[before:])
			}
		})
	}
}

// NotFound is the handler of a peer that answers every request 404: enough for a leg
// whose verdict is whether its request arrived.
func NotFound(*Peer) http.Handler { return http.NotFoundHandler() }

// UntrustingBase is a caller's base transport for the call c, whose TLSClientConfig
// holds an empty root set and a VerifyConnection callback of its own. A leg built over
// it refuses every peer unless the trust parameter replaces that root set. The SDK
// documents that the parameter replaces only the root set and keeps the base's other
// TLS settings, so when c sets the parameter, the test fails at its end unless the
// callback ran: a leg that rebuilt the TLS settings with only the pool would reach
// the peer without it.
func UntrustingBase[T TB](c Call[T]) *http.Transport {
	var verified atomic.Bool
	// An empty pool is refused before any dial, so only a pool that holds a
	// certificate reaches the handshake where the callback runs.
	if c.Roots != nil && !c.Roots.Equal(x509.NewCertPool()) {
		c.T.Cleanup(func() {
			if !verified.Load() {
				c.T.Errorf("peernet: the base transport's VerifyConnection never ran, so the leg dropped " +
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
