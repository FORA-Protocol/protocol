package peernet

import (
	"crypto/x509"
	"errors"
	"net/http"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/trust"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/trustlegs"
)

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
func TrustLegs[T trustlegs.Runner[T]](t T, handler func(*Peer) http.Handler, legs []trustlegs.Leg[T]) {
	t.Helper()
	proxy, err := watchProxy()
	if err != nil {
		t.Fatalf("peernet: %v", err)
	}
	for _, leg := range legs {
		t.Run(leg.Name, func(t T) {
			peer := Serve(t, handler)
			drive := func(roots *x509.CertPool) error {
				return leg.Drive(trustlegs.Call[T]{T: t, Target: peer.Target, Roots: roots})
			}
			err := proxy.unused(t, func() error { return drive(nil) })
			peer.Refused(t, err)
			err = proxy.unused(t, func() error { return drive(peer.RootCAs) })
			peer.Reached(t, leg.Path, err)
			if leg.RootsInOwnBase {
				return
			}
			before := len(peer.Paths())
			err = drive(x509.NewCertPool())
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
