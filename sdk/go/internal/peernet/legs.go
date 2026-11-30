package peernet

import (
	"crypto/x509"
	"net/http"
)

// Leg is one leg the SDK builds, as a private-CA test drives it.
type Leg[T any] struct {
	// Name names the leg's subtest.
	Name string
	// Path is the request the leg sends to the peer.
	Path string
	// Call drives the leg through the SDK's public API.
	Call func(c Call[T]) error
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

// TrustLegs runs the two private-CA cases of each leg, in a subtest named for it,
// against a fresh peer serving handler(peer). Without the trust parameter the leg's
// TLS check refuses the test CA, so no request reaches the peer (Peer.Refused). With
// the parameter set to the test CA, the leg's request reaches the peer at its path
// (Peer.Reached).
func TrustLegs[T Runner[T]](t T, handler func(*Peer) http.Handler, legs []Leg[T]) {
	t.Helper()
	for _, leg := range legs {
		t.Run(leg.Name, func(t T) {
			peer := Serve(t, handler)
			peer.Refused(t, leg.Call(Call[T]{T: t, Peer: peer}))
			err := leg.Call(Call[T]{T: t, Peer: peer, Roots: peer.RootCAs})
			peer.Reached(t, leg.Path, err)
		})
	}
}

// NotFound is the handler of a peer that answers every request 404: enough for a leg
// whose verdict is whether its request arrived.
func NotFound(*Peer) http.Handler { return http.NotFoundHandler() }

