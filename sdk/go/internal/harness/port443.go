package harness

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// OnPort443 serves the peer on port 443 of its name, https://<name>.fora.test with no
// port, where a free port is the default. Profile 1.1 keeps a key directory's
// revocation list on the directory's origin, and so on port 443, so a directory served
// on any other port names no valid revocation_url: the peers that serve directories with
// revocation lists, and the issuers' entitlement key directories, use this option.
//
// Every peer of a run on port 443 shares one listener, which routes each connection to
// the peer its TLS server name names. So one name serves on port 443 for one test at a
// time: a test that takes a peer with this option does not call t.Parallel, and neither
// do its subtests. A second peer of the same name on port 443 fails the test that asks
// for it. Connections and Handshakes count the handshakes that name the peer, and a peer
// that is closed answers 421 (Misdirected Request) until its name is taken again.
func OnPort443() Option {
	return func(s *settings) { s.port443 = true }
}

// port443 is the shared listener on port 443 of one address, and the peers it routes to
// by name.
type port443 struct {
	mu    sync.Mutex
	peers map[string]*Peer
}

var (
	port443Mu      sync.Mutex
	port443Servers = map[netip.Addr]*port443{}
)

// servePort443 registers p under its name on the port 443 listener of addr, starting
// that listener the first time, and unregisters it when p stops.
func servePort443(tb testing.TB, p *Peer, addr netip.Addr, m material) {
	tb.Helper()
	srv, err := port443At(addr, m)
	if err != nil {
		tb.Fatalf("harness: port 443 of %s: %v", addr, err)
	}
	srv.mu.Lock()
	if _, taken := srv.peers[p.Name]; taken {
		srv.mu.Unlock()
		tb.Fatalf("harness: %s already serves on port 443 in this run; a test that takes a peer on port 443 "+
			"runs alone (no t.Parallel)", p.Name)
	}
	srv.peers[p.Name] = p
	srv.mu.Unlock()
	var once sync.Once
	p.stop = func() {
		once.Do(func() {
			srv.mu.Lock()
			defer srv.mu.Unlock()
			if srv.peers[p.Name] == p {
				delete(srv.peers, p.Name)
			}
		})
	}
	tb.Cleanup(p.stop)
}

// port443At returns the listener on port 443 of addr, started on first use. It serves
// until the test process ends.
func port443At(addr netip.Addr, m material) (*port443, error) {
	port443Mu.Lock()
	defer port443Mu.Unlock()
	if srv, ok := port443Servers[addr]; ok {
		return srv, nil
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", net.JoinHostPort(addr.String(), "443"))
	if err != nil {
		return nil, err
	}
	srv := &port443{peers: map[string]*Peer{}}
	tlsLn := tls.NewListener(ln, &tls.Config{
		Certificates:       []tls.Certificate{m.leaf},
		MinVersion:         tls.VersionTLS12,
		GetConfigForClient: srv.counted,
	})
	server := &http.Server{
		Handler: http.HandlerFunc(srv.route), ReadHeaderTimeout: 10 * time.Second, ErrorLog: silent(),
	}
	go func() { _ = server.Serve(tlsLn) }()
	port443Servers[addr] = srv
	return srv, nil
}

// peerNamed returns the peer registered under name, or nil.
func (s *port443) peerNamed(name string) *Peer {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.peers[strings.ToLower(name)]
}

// counted counts the handshake, and the connection it began on, on the peer the
// client's server name names.
func (s *port443) counted(hello *tls.ClientHelloInfo) (*tls.Config, error) {
	if p := s.peerNamed(hello.ServerName); p != nil {
		p.connections.Add(1)
		p.handshakes.Add(1)
	}
	return nil, nil
}

// route hands the request to the peer its TLS server name names, and answers 421 when
// no peer of that name serves.
func (s *port443) route(w http.ResponseWriter, r *http.Request) {
	name := ""
	if r.TLS != nil {
		name = r.TLS.ServerName
	}
	p := s.peerNamed(name)
	if p == nil {
		http.Error(w, "harness: no peer serves "+name+" on port 443", http.StatusMisdirectedRequest)
		return
	}
	p.handle(w, r)
}
