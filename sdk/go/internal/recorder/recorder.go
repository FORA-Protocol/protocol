// Package recorder records what reaches a test's side of the wire: the requests a
// transport is handed, and the connections a loopback origin accepts.
//
// Transport stands in for, or wraps, the transport a client is given, and keeps a copy
// of every request it sees. Func turns a function into a transport, and Reply is the
// Func that gives one fixed answer. Origin is a plaintext loopback server that counts
// the connections it accepts, the observable that tells a refusal before the dial from
// a dial that reached the server and failed later. Serve starts one on a listener the
// caller already holds, as the peer harness's proxy listener does.
//
// It is test support, imported only by _test.go files and the peer harness. Like
// vectorio and peernet it does not import testing: StartOrigin takes the few methods of
// testing.TB it uses.
package recorder

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Func is a function used as an http.RoundTripper.
type Func func(*http.Request) (*http.Response, error)

// RoundTrip calls f.
func (f Func) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// Reply is a Func that answers every request with status, header and body.
func Reply(status int, header http.Header, body string) Func {
	if header == nil {
		header = http.Header{}
	}
	return func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode:    status,
			Header:        header.Clone(),
			Body:          io.NopCloser(strings.NewReader(body)),
			ContentLength: int64(len(body)),
			Request:       req,
		}, nil
	}
}

// Exchange is one request a Transport was handed, and the header of the answer.
type Exchange struct {
	// Request is a clone of the request, its body readable again from Body.
	Request *http.Request
	// Body is the request body as it was sent; nil when the request had none.
	Body []byte
	// ResponseHeader is the header of the answer, or nil when the round trip failed.
	ResponseHeader http.Header
}

// Transport records every request it is handed, then answers it: with Answer when it
// is set, else through Next when that is set, else with an empty 200. It is safe for
// concurrent use.
type Transport struct {
	Answer Func
	Next   http.RoundTripper

	mu   sync.Mutex
	seen []Exchange
}

// RoundTrip records req and answers it. It reads and closes req's body, as the
// RoundTripper contract allows, and never writes req: what it records and what it
// passes on are clones that each carry their own copy of the body.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		var err error
		if body, err = io.ReadAll(req.Body); err != nil {
			return nil, err
		}
		_ = req.Body.Close()
	}
	t.mu.Lock()
	index := len(t.seen)
	t.seen = append(t.seen, Exchange{Request: withBody(req, body), Body: body})
	t.mu.Unlock()

	resp, err := t.answer(withBody(req, body))
	if resp != nil {
		t.mu.Lock()
		t.seen[index].ResponseHeader = resp.Header.Clone()
		t.mu.Unlock()
	}
	return resp, err
}

// withBody is a clone of req that reads body, or no body when req had none.
func withBody(req *http.Request, body []byte) *http.Request {
	clone := req.Clone(req.Context())
	if req.Body != nil {
		clone.Body = io.NopCloser(bytes.NewReader(body))
	}
	return clone
}

func (t *Transport) answer(req *http.Request) (*http.Response, error) {
	switch {
	case t.Answer != nil:
		return t.Answer(req)
	case t.Next != nil:
		return t.Next.RoundTrip(req)
	default:
		return Reply(http.StatusOK, nil, "")(req)
	}
}

// Seen returns every exchange so far, in the order the requests arrived.
func (t *Transport) Seen() []Exchange {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]Exchange(nil), t.seen...)
}

// Last returns the latest exchange, or nil when no request has arrived.
func (t *Transport) Last() *Exchange {
	seen := t.Seen()
	if len(seen) == 0 {
		return nil
	}
	return &seen[len(seen)-1]
}

// URLs returns the URL of every request so far, in order.
func (t *Transport) URLs() []string {
	seen := t.Seen()
	urls := make([]string, len(seen))
	for i, e := range seen {
		urls[i] = e.Request.URL.String()
	}
	return urls
}

// TB is the part of testing.TB that StartOrigin uses.
type TB interface {
	Helper()
	Fatalf(format string, args ...any)
	Cleanup(f func())
}

// Origin is a plaintext server that answers 404 and counts the connections it accepts,
// TLS or not: a client that tries a TLS handshake on it is counted, then fails.
type Origin struct {
	// URL is the origin's base URL, http://host:port.
	URL string

	srv      *httptest.Server
	accepted atomic.Int64
}

// Serve starts an Origin on ln. The caller closes it.
func Serve(ln net.Listener) *Origin {
	o := &Origin{}
	o.srv = &httptest.Server{Listener: ln, Config: &http.Server{
		Handler:           http.NotFoundHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		ConnState: func(_ net.Conn, s http.ConnState) {
			if s == http.StateNew {
				o.accepted.Add(1)
			}
		},
	}}
	o.srv.Start()
	o.URL = o.srv.URL
	return o
}

// StartOrigin starts an Origin on 127.0.0.1 and a free port, and closes it when the
// test ends.
func StartOrigin(t TB) *Origin {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("recorder: listen on 127.0.0.1: %v", err)
	}
	o := Serve(ln)
	t.Cleanup(o.Close)
	return o
}

// Close stops the origin.
func (o *Origin) Close() { o.srv.Close() }

// Port returns the origin's port.
func (o *Origin) Port() string {
	return strconv.Itoa(o.srv.Listener.Addr().(*net.TCPAddr).Port)
}

// Accepted returns how many connections the origin has accepted.
func (o *Origin) Accepted() int64 {
	return o.accepted.Load()
}
