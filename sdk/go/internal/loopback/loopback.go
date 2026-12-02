// Package loopback serves a test origin on 127.0.0.1 that counts the connections it
// accepts. The count is what tells a refusal before the dial from everything else: a
// leg that refuses its target opens no connection, and one that dials is counted even
// when it then refuses the server's certificate or answer.
//
// It is test support: only _test.go files and another test-support package under
// sdk/go/internal (trustlegs) import it, so no SDK build links it. It does not import
// testing.
package loopback

import (
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
)

// Origin is an httptest server, not yet started, that answers every request 404 and
// counts each connection when it accepts it, before any TLS handshake. Its caller
// starts it (Start or StartTLS) and closes it.
type Origin struct {
	*httptest.Server
	accepted atomic.Int64
}

// NewOrigin returns an Origin. It logs nothing: a client that refuses the server's
// certificate aborts the handshake, and net/http would log each such refusal.
func NewOrigin() *Origin {
	o := &Origin{Server: httptest.NewUnstartedServer(http.NotFoundHandler())}
	o.Config.ErrorLog = log.New(io.Discard, "", 0)
	o.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			o.accepted.Add(1)
		}
	}
	return o
}

// Accepted returns how many connections the origin has accepted so far.
func (o *Origin) Accepted() int64 { return o.accepted.Load() }

// Port returns the port the origin listens on.
func (o *Origin) Port() string { return strconv.Itoa(o.Listener.Addr().(*net.TCPAddr).Port) }

// TB is the part of testing.TB that Serve uses.
type TB interface {
	Cleanup(f func())
}

// Serve starts an Origin in plaintext on 127.0.0.1 and closes it when the test ends.
func Serve(t TB) *Origin {
	o := NewOrigin()
	o.Start()
	t.Cleanup(o.Close)
	return o
}
