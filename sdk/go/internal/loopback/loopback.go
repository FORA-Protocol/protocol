// Package loopback starts the servers the harness packages under sdk/go/internal start,
// counts the connections each accepts, and writes the one fixed answer a test's server
// gives every request (Answer). A server listens on a free port of 127.0.0.1
// unless its caller hands it a listener, which is how the peer harness (peernet) serves
// its peer and its proxy listener on the peer network's address. The count is what
// tells a refusal before the dial from everything else: a leg that refuses its target
// opens no connection, and one that dials is counted even when it then refuses the
// server's certificate or answer.
//
// It is test support: only _test.go files and other test-support packages under
// sdk/go/internal (trustlegs, peernet) import it, so no SDK build links it. It does
// not import testing.
package loopback

import (
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
)

// Origin is a started httptest server that counts each connection when it accepts it,
// before any TLS handshake. Its caller closes it.
type Origin struct {
	*httptest.Server
	accepted atomic.Int64
}

// Options says where an Origin listens, what it answers and whether it serves TLS.
// The zero value is a plaintext server on a free port of 127.0.0.1 that answers every
// request 404.
type Options struct {
	// Listener is the listener the Origin serves on. Nil means a free port of
	// 127.0.0.1. The Origin closes it when it is closed.
	Listener net.Listener
	// Handler answers each request. Nil answers 404.
	Handler http.Handler
	// TLS, when set, makes the Origin serve HTTPS under it. A config with no
	// Certificates presents httptest's own certificate (Origin.Certificate).
	TLS *tls.Config
}

// Start starts an Origin as opts says. It logs nothing: a client that refuses the
// server's certificate aborts the handshake, and net/http would log each such refusal.
func Start(opts Options) *Origin {
	handler := opts.Handler
	if handler == nil {
		handler = http.NotFoundHandler()
	}
	srv := httptest.NewUnstartedServer(handler)
	if opts.Listener != nil {
		_ = srv.Listener.Close()
		srv.Listener = opts.Listener
	}
	o := &Origin{Server: srv}
	o.Config.ErrorLog = log.New(io.Discard, "", 0)
	o.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			o.accepted.Add(1)
		}
	}
	if opts.TLS == nil {
		o.Start()
		return o
	}
	o.TLS = opts.TLS
	o.StartTLS()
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
	o := Start(Options{})
	t.Cleanup(o.Close)
	return o
}

// Answer is one fixed answer a server gives every request: the status (0 is 200), the
// Content-Type, further header lines and the body. An empty ContentType sends no
// Content-Type at all: net/http would otherwise sniff one from the body's first bytes.
// It is the handler of every fixed-answer server the Go tests start, in process or on
// the peer network (peernet.Replying), so an answer is the same bytes on both.
type Answer struct {
	Status      int
	ContentType string
	// Header holds further header lines. The values of one name are sent as repeated
	// lines, in order.
	Header http.Header
	Body   string
}

// ServeHTTP writes a.
func (a Answer) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	if a.ContentType != "" {
		w.Header().Set("Content-Type", a.ContentType)
	} else {
		w.Header()["Content-Type"] = nil
	}
	for name, values := range a.Header {
		for _, v := range values {
			w.Header().Add(name, v)
		}
	}
	if a.Status != 0 {
		w.WriteHeader(a.Status)
	}
	_, _ = w.Write([]byte(a.Body))
}
