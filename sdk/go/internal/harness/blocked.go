package harness

import (
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// Blocked is a TLS server on a reserved address (loopback) that the SDK's SSRF guard
// refuses. A client that refuses its target before the dial opens no connection, and
// one that dials is counted even when it then refuses the server's certificate. The
// count is what tells the two apart.
//
// A test that checks an absence (no connection) carries a positive control that shows
// the step under it happened. Blocked fails its test at teardown if it saw a connection,
// unless the test called Dialled to say the client under test is built without the guard
// by design.
type Blocked struct {
	Target
	accepted atomic.Int64
	allowed  atomic.Bool
}

// BlockedOption configures NewBlocked.
type BlockedOption func(*blockedSettings)

type blockedSettings struct {
	plain  bool
	answer *Answer
}

// Responding makes the blocked server answer every request with a, not 404: for a test of
// a client built without the guard by design, which reads what it dials. The test calls
// Dialled.
func Responding(a Answer) BlockedOption {
	return func(s *blockedSettings) { s.answer = &a }
}

// Plain serves the blocked address over http, with no TLS: a listener that counts the
// connections of a client that dials a plaintext or a non-TLS target, such as the
// resolver-default corpus's plain-http and https-at-a-plaintext-listener rows.
func Plain() BlockedOption {
	return func(s *blockedSettings) { s.plain = true }
}

// NewBlocked starts a Blocked server and closes it when the test ends. It answers every
// request 404 unless Responding says otherwise, and logs nothing: a client that refuses
// its certificate aborts the handshake, and net/http would log each such refusal.
func NewBlocked(tb testing.TB, opts ...BlockedOption) *Blocked {
	tb.Helper()
	var cfg blockedSettings
	for _, opt := range opts {
		opt(&cfg)
	}
	b := &Blocked{}
	handler := http.NotFoundHandler()
	if cfg.answer != nil {
		answer := *cfg.answer
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { answer.serve(w, r) })
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.Config.ErrorLog = silent()
	srv.Config.ConnState = countAccepted(&b.accepted)
	if cfg.plain {
		srv.Start()
		b.Target = Target{URL: srv.URL, Host: srv.Listener.Addr().String()}
	} else {
		srv.StartTLS()
		roots := x509.NewCertPool()
		roots.AddCert(srv.Certificate())
		b.Target = Target{URL: srv.URL, Host: srv.Listener.Addr().String(), Trust: roots}
	}
	tb.Cleanup(func() {
		srv.Close()
		if n := b.accepted.Load(); n != 0 && !b.allowed.Load() {
			tb.Errorf("harness: the blocked address %s saw %d connections, want none", b.Host, n)
		}
	})
	return b
}

// Connections returns how many connections the server has accepted.
func (b *Blocked) Connections() int64 { return b.accepted.Load() }

// Dialled says that the client under test dials the blocked address by design, so a
// connection is not a failure.
func (b *Blocked) Dialled() { b.allowed.Store(true) }
