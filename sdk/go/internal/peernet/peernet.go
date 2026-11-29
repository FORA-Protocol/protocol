// Package peernet serves the live TLS peer of the Go SDK's peer suites: the tests
// that reach a server through the SDK's normal guarded path, with the SSRF guard on
// and real TLS.
//
// No address on a test machine passes the guard, so those tests run only inside the
// container scripts/peer-suites.sh starts on a network of public address space. There
// Name resolves, through a hosts entry, to the container's own address, and
// /peer-tls holds the run's test CA (ca.pem) and a leaf for Name signed by it
// (leaf.pem, leaf.key). Each peer test file carries the build tag peernet, which
// only that script builds with, so an in-process `go test` neither runs nor skips
// them.
//
// It is test support, imported only by _test.go files. Like vectorio and
// importclosure it does not import testing: Serve takes the few methods of
// testing.TB it uses.
package peernet

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// Name is the host name every peer is served under. scripts/peer-suites.sh maps it
// to the container's own address with a hosts entry.
const Name = "peer.fora.test"

// tlsDir is where scripts/peer-suites.sh mounts the run's test CA and the peer's leaf.
const tlsDir = "/peer-tls"

// TB is the part of testing.TB that Serve uses.
type TB interface {
	Helper()
	Fatalf(format string, args ...any)
	Cleanup(f func())
	Context() context.Context
}

// Peer is a TLS server on the address Name resolves to, serving the run's leaf.
type Peer struct {
	// URL is the peer's origin, https://peer.fora.test:<port>.
	URL string
	// Host is the peer's host and port, peer.fora.test:<port>: what an offer's
	// exchange field or a bare-domain face takes.
	Host string
	// RootCAs holds the run's test CA alone: the value of the SDK's RootCAs fields
	// and of connect.WithRootCAs that makes a leg trust this peer.
	RootCAs *x509.CertPool

	mu    sync.Mutex
	paths []string
}

// Paths returns the path of every request the peer received, in arrival order. A
// TLS handshake the client refused never reaches the handler, so it adds nothing.
func (p *Peer) Paths() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.paths...)
}

// Refused fails the test unless err is the TLS verification failure of a client
// that does not trust the run's test CA (x509.UnknownAuthorityError, reachable
// through errors.As), and the peer received no request.
func (p *Peer) Refused(t TB, err error) {
	t.Helper()
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) {
		t.Fatalf("peernet: want a TLS verification failure against the test CA, got %v", err)
	}
	if paths := p.Paths(); len(paths) != 0 {
		t.Fatalf("peernet: the peer received %v, want no request", paths)
	}
}

// Reached fails the test unless the peer received a request for path.
func (p *Peer) Reached(t TB, path string) {
	t.Helper()
	paths := p.Paths()
	if !slices.Contains(paths, path) {
		t.Fatalf("peernet: the peer received %v, want a request for %s", paths, path)
	}
}

func (p *Peer) record(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.paths = append(p.paths, r.URL.Path)
		p.mu.Unlock()
		next.ServeHTTP(w, r)
	})
}

// Serve starts a peer on a free port of the address Name resolves to, serving
// handler, and closes it when the test ends. Before it serves, it dials the peer
// through the SDK's own guard (resolvers.SSRFGuard), so a network the guard refuses
// fails here, naming the address, rather than in every leg's test. Outside the
// peer network, with no /peer-tls, it fails and says how to run the suite; it never
// skips.
func Serve(t TB, handler http.Handler) *Peer {
	t.Helper()
	roots, leaf, err := loadTLS()
	if err != nil {
		t.Fatalf("peernet: %v", err)
	}
	ln, addr, err := listen(t.Context())
	if err != nil {
		t.Fatalf("peernet: %v", err)
	}
	host := net.JoinHostPort(Name, strconv.Itoa(ln.Addr().(*net.TCPAddr).Port))
	if err := checkGuard(t.Context(), host); err != nil {
		_ = ln.Close()
		t.Fatalf("peernet: %s resolves to %s, and dialling it through the SDK's SSRF guard failed: %v",
			Name, addr, err)
	}
	p := &Peer{URL: "https://" + host, Host: host, RootCAs: roots}
	srv := &http.Server{
		Handler:           p.record(handler),
		ReadHeaderTimeout: 10 * time.Second,
		// A client that refuses the leaf aborts the handshake; the server would log
		// each such refusal, which is the outcome half of the tests expect.
		ErrorLog: log.New(io.Discard, "", 0),
	}
	tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS12})
	go func() { _ = srv.Serve(tlsLn) }()
	t.Cleanup(func() { _ = srv.Close() })
	return p
}

// loadTLS reads the run's test CA as a pool and the peer's leaf as a certificate.
func loadTLS() (*x509.CertPool, tls.Certificate, error) {
	if _, err := os.Stat(tlsDir); errors.Is(err, fs.ErrNotExist) {
		return nil, tls.Certificate{}, fmt.Errorf(
			"%s is missing: the peer suite runs only on the peer network; run scripts/peer-suites.sh go", tlsDir)
	}
	caPEM, err := os.ReadFile(filepath.Join(tlsDir, "ca.pem"))
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, tls.Certificate{}, fmt.Errorf("%s/ca.pem holds no certificate", tlsDir)
	}
	leaf, err := tls.LoadX509KeyPair(filepath.Join(tlsDir, "leaf.pem"), filepath.Join(tlsDir, "leaf.key"))
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	return roots, leaf, nil
}

// listen opens a listener on port 0 of the one address Name resolves to.
func listen(ctx context.Context) (net.Listener, netip.Addr, error) {
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", Name)
	if err != nil {
		return nil, netip.Addr{}, fmt.Errorf("%s does not resolve (run scripts/peer-suites.sh go): %w", Name, err)
	}
	if len(addrs) != 1 {
		return nil, netip.Addr{}, fmt.Errorf("%s resolves to %v, want the container's one address", Name, addrs)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", net.JoinHostPort(addrs[0].String(), "0"))
	if err != nil {
		return nil, netip.Addr{}, err
	}
	return ln, addrs[0], nil
}

// checkGuard dials host through the dialer the SDK's guarded legs use, which
// resolves it and refuses a blocked address before connecting. The connection is
// closed unused; the server sees it as a handshake that never started.
func checkGuard(ctx context.Context, host string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := resolvers.SSRFGuard(nil).DialContext(ctx, "tcp", host)
	if err != nil {
		return err
	}
	return conn.Close()
}
