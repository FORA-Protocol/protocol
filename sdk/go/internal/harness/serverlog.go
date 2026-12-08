package harness

import (
	"io"
	"log"
	"net"
	"net/http"
	"sync/atomic"
)

// silent is the error log of a harness server: a client that refuses the server's
// certificate aborts the handshake, and net/http would log each such refusal.
func silent() *log.Logger { return log.New(io.Discard, "", 0) }

// countAccepted is the ConnState of a harness server that counts each accepted
// connection in n, whether or not a request follows it.
func countAccepted(n *atomic.Int64) func(net.Conn, http.ConnState) {
	return func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			n.Add(1)
		}
	}
}
