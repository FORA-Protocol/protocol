// Package harness is the Go SDK's test support, the one place a test gets a peer, a
// key, the agent, a clock or a blocked address from (ADR-005). Each constructor takes
// testing.TB, calls tb.Helper() and registers its teardown with tb.Cleanup.
//
// A peer is a TLS server on the peer network that scripts/peer-suites.sh builds: a
// network of public address space, so the SDK's SSRF guard passes its address and the
// SDK reaches it through its normal guarded path. Its leaf names every host of the
// cast, and a test trusts the run's test CA only through the SDK's explicit trust
// parameter (Peer.Trust). A constructor that needs the peer network fails outside it
// and names the script; it never skips.
//
// The package imports no package of the SDK, so a test inside any SDK package can
// import it. What needs the SDK (clients, the Exchange, the origin, the refusal check)
// is in package stack, which builds on this one.
package harness

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Target is a server a client is pointed at.
type Target struct {
	// URL is the target's origin, https://<host>.
	URL string
	// Host is the target's host and port: what an offer's exchange field or a
	// bare-domain face takes.
	Host string
	// Trust holds the roots the target's certificate chains to: the value of the SDK's
	// trust parameter that makes a client trust the target.
	Trust *x509.CertPool
}

// URLFor returns the URL of path at the target.
func (t Target) URLFor(path string) string { return t.URL + path }

// Peer is a TLS server of the cast.
type Peer struct {
	Target
	// Name is the peer's host without its port, <name>.fora.test.
	Name string

	mu       sync.Mutex
	requests []Request
	routes   map[string]serveFunc
	holds    map[string]*Gate
	fallback serveFunc

	connections atomic.Int64
	handshakes  atomic.Int64

	// stop closes the server and waits for it to stop serving, once.
	stop func()
}

// Option configures NewPeer.
type Option func(*settings)

type settings struct {
	name    string
	handler http.Handler
	port443 bool
}

// Named serves the peer as the cast member name: "exchange-a" is exchange-a.fora.test.
// The default is "peer".
func Named(name string) Option {
	return func(s *settings) { s.name = name }
}

// Serving serves h for every path that has no route: for the SDK's own server under
// test, which a client of the SDK then calls over the peer network.
func Serving(h http.Handler) Option {
	return func(s *settings) { s.handler = h }
}

// ServingAt is Serving for a handler mounted at one path, such as the one a Connect
// service constructor returns with its path.
func ServingAt(path string, h http.Handler) Option {
	return Serving(Mount(path, h))
}

// Mount returns a handler that serves h at path, and answers 404 elsewhere.
func Mount(path string, h http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle(path, h)
	return mux
}

// NewPeer starts a peer on a free port of the address its name resolves to, and closes
// it when the test ends. A peer with no Answer, route or handler answers 404 with an
// empty body.
func NewPeer(tb testing.TB, opts ...Option) *Peer {
	tb.Helper()
	cfg := settings{name: "peer"}
	for _, opt := range opts {
		opt(&cfg)
	}
	m, err := loadTLS()
	if err != nil {
		tb.Fatalf("harness: %v", err)
	}
	host, err := m.hostOf(cfg.name)
	if err != nil {
		tb.Fatalf("harness: %v", err)
	}
	addr, err := addressOf(tb.Context(), host)
	if err != nil {
		tb.Fatalf("harness: %v", err)
	}
	p := &Peer{Name: host, routes: map[string]serveFunc{}, holds: map[string]*Gate{}}
	if cfg.handler != nil {
		p.fallback = ignoringRecord(cfg.handler)
	}
	if cfg.port443 {
		p.Target = Target{URL: "https://" + host, Host: host, Trust: m.roots}
		servePort443(tb, p, addr, m)
		return p
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(tb.Context(), "tcp", net.JoinHostPort(addr.String(), "0"))
	if err != nil {
		tb.Fatalf("harness: %v", err)
	}
	hostport := net.JoinHostPort(host, strconv.Itoa(ln.Addr().(*net.TCPAddr).Port))
	p.Target = Target{URL: "https://" + hostport, Host: hostport, Trust: m.roots}
	p.serve(tb, ln, m)
	return p
}

// AnsweringPeer starts a peer, as NewPeer does, that answers every request with a.
func AnsweringPeer(tb testing.TB, a Answer, opts ...Option) *Peer {
	tb.Helper()
	p := NewPeer(tb, opts...)
	p.Answer(a)
	return p
}

// serve runs the peer's server on ln until the test ends.
func (p *Peer) serve(tb testing.TB, ln net.Listener, m material) {
	tb.Helper()
	srv, tlsLn := tlsServer(ln, m, p.handle, func(*tls.ClientHelloInfo) { p.handshakes.Add(1) })
	srv.ConnState = countAccepted(&p.connections)
	served := make(chan error, 1)
	go func() { served <- srv.Serve(tlsLn) }()
	var once sync.Once
	p.stop = func() {
		once.Do(func() {
			_ = srv.Close()
			if err := <-served; !errors.Is(err, http.ErrServerClosed) {
				tb.Errorf("harness: the peer at %s stopped serving: %v", p.Host, err)
			}
		})
	}
	tb.Cleanup(p.stop)
}

// tlsServer is the server a harness listener runs: handler over ln, with the run's leaf
// and TLS 1.2 at least, and onHello called with each client hello. Its error log is
// silent: a client that refuses the leaf aborts the handshake, the server would log
// each such refusal, and that refusal is the outcome half of the tests expect.
func tlsServer(
	ln net.Listener, m material, handler http.HandlerFunc, onHello func(*tls.ClientHelloInfo),
) (*http.Server, net.Listener) {
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, ErrorLog: silent()}
	return srv, tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{m.leaf},
		MinVersion:   tls.VersionTLS12,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			onHello(hello)
			return nil, nil
		},
	})
}

// Close stops the peer before the test ends: its address then refuses connections, as the
// address of a server that is gone does. The test's end closes it again with no effect.
func (p *Peer) Close() { p.stop() }

// handle records the request, waits at the Gate that holds its path (Hold), and
// answers it: a route of its path first, then the handler of Serving or the Answer of
// Answer, then 404.
func (p *Peer) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(body))
	req := newRequest(r, body)
	p.mu.Lock()
	p.requests = append(p.requests, req)
	gate := p.holds[r.URL.Path]
	p.mu.Unlock()
	if gate != nil {
		gate.pass(r.Context())
	}
	p.mu.Lock()
	h, ok := p.routes[r.URL.Path]
	if !ok {
		h = p.fallback
	}
	p.mu.Unlock()
	if h == nil {
		http.NotFound(w, r)
		return
	}
	h(w, r, req)
}

// serveFunc answers a request, which the peer has recorded as req.
type serveFunc func(w http.ResponseWriter, r *http.Request, req Request)

// ignoringRecord is the serveFunc of a handler that reads the request itself.
func ignoringRecord(h http.Handler) serveFunc {
	return func(w http.ResponseWriter, r *http.Request, _ Request) { h.ServeHTTP(w, r) }
}

// answering is the serveFunc of one fixed Answer.
func answering(a Answer) serveFunc {
	return func(w http.ResponseWriter, r *http.Request, _ Request) { a.serve(w, r) }
}

// answeringWith is the serveFunc of the Answer fn returns for the request.
func answeringWith(fn func(Request) Answer) serveFunc {
	return func(w http.ResponseWriter, r *http.Request, req Request) { fn(req).serve(w, r) }
}

// Answer answers every path that has no route with a.
func (p *Peer) Answer(a Answer) { p.setFallback(answering(a)) }

// AnswerFunc answers every path that has no route with the Answer fn returns.
func (p *Peer) AnswerFunc(fn func(Request) Answer) { p.setFallback(answeringWith(fn)) }

// Route answers requests for path with a. It replaces an earlier route of the path.
func (p *Peer) Route(path string, a Answer) { p.setRoute(path, answering(a)) }

// RouteFunc answers requests for path with the Answer fn returns for the request.
func (p *Peer) RouteFunc(path string, fn func(Request) Answer) { p.setRoute(path, answeringWith(fn)) }

// Handle serves path with h, for the SDK's own server under test or a behavior no
// Answer states. It replaces an earlier route of the path.
func (p *Peer) Handle(path string, h http.Handler) { p.setRoute(path, ignoringRecord(h)) }

// Serve serves every path that has no route with h.
func (p *Peer) Serve(h http.Handler) { p.setFallback(ignoringRecord(h)) }

// Hold holds every request for path at g until the test opens it (Gate). The peer
// records a held request when it arrives, so Requests lists it before it is answered,
// and answers it as it answers the path at the moment g opens.
func (p *Peer) Hold(path string, g *Gate) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.holds[path] = g
}

func (p *Peer) setFallback(fn serveFunc) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fallback = fn
}

func (p *Peer) setRoute(path string, fn serveFunc) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.routes[path] = fn
}

// Requests returns every request the peer received, in arrival order. A TLS handshake
// the client refused never reaches the handler, so it adds nothing.
func (p *Peer) Requests() []Request {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.requests)
}

// Paths returns the path of each request, in arrival order.
func (p *Peer) Paths() []string {
	reqs := p.Requests()
	paths := make([]string, 0, len(reqs))
	for _, r := range reqs {
		paths = append(paths, r.Path)
	}
	return paths
}

// Only returns the single request the peer received, and fails tb on any other count.
func (p *Peer) Only(tb testing.TB) Request {
	tb.Helper()
	reqs := p.Requests()
	if len(reqs) != 1 {
		tb.Fatalf("harness: the peer received %d requests %v, want exactly one", len(reqs), p.Paths())
	}
	return reqs[0]
}

// Connections returns how many connections the peer has accepted, before any TLS
// handshake. It is what tells a refusal before the dial from everything else.
func (p *Peer) Connections() int64 { return p.connections.Load() }

// Handshakes returns how many TLS handshakes began.
func (p *Peer) Handshakes() int64 { return p.handshakes.Load() }

// Untrusted fails tb unless err is the TLS verification failure of a client that does
// not trust the run's test CA (x509.UnknownAuthorityError, reachable through
// errors.As), and the peer received no request.
func (p *Peer) Untrusted(tb testing.TB, err error) {
	tb.Helper()
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) {
		tb.Fatalf("harness: want a TLS verification failure against the test CA, got %v", err)
	}
	if paths := p.Paths(); len(paths) != 0 {
		tb.Fatalf("harness: the peer received %v, want no request", paths)
	}
}

// Reached fails tb unless the peer received a request for path, at any point in the
// sequence. err is what the client returned, reported with the failure: the peer may
// answer in a way the client refuses, so it is not itself the verdict.
func (p *Peer) Reached(tb testing.TB, path string, err error) {
	tb.Helper()
	if paths := p.Paths(); !slices.Contains(paths, path) {
		tb.Fatalf("harness: the peer received %v, want a request for %s (the client returned %v)",
			paths, path, err)
	}
}

// OwnTransport returns the transport of OwnClient: the transport a user supplies, as a
// base under the SDK's own, that trusts the peer's test CA and nothing else.
func OwnTransport(tb testing.TB, t Target, opts ...OwnOption) http.RoundTripper {
	tb.Helper()
	return OwnClient(tb, t, opts...).Transport
}

// OwnClient returns the client a user supplies through the SDK's option to bring one: an
// *http.Client that trusts the peer's test CA and nothing else, with no proxy. An
// OwnOption replaces its transport with a misbehaving one.
func OwnClient(tb testing.TB, t Target, opts ...OwnOption) *http.Client {
	tb.Helper()
	tr := &http.Transport{
		TLSClientConfig: trusting(t.Trust),
	}
	tb.Cleanup(tr.CloseIdleConnections)
	client := &http.Client{Transport: tr}
	for _, opt := range opts {
		opt(client)
	}
	return client
}
