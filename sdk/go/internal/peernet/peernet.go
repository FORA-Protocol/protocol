// Package peernet serves the live TLS peer of the Go SDK's peer suites: the tests
// that reach a server through the SDK's normal guarded path, with the SSRF guard on
// and real TLS.
//
// No address on a test machine passes the guard, so those tests run only inside the
// container scripts/peer-suites.sh starts on a network of public address space. There
// /peer-tls holds the run's test CA (ca.pem) and a leaf signed by it (leaf.pem,
// leaf.key), and the one DNS name the leaf carries resolves, through a hosts entry, to
// the container's own address. The harness reads the name from the leaf, so the name
// it serves and the name the certificate proves cannot disagree. Each peer test file
// is named *_peer_test.go, carries the build tag peernet and names its tests
// TestPeer..., which only that script selects (and checks), so an in-process
// `go test` neither runs nor skips them.
//
// It is test support, imported only by _test.go files. The legs TrustLegs drives are
// declared in files both builds read, with the types of package trustlegs, whose
// KeepGuard drives the same legs in process.
package peernet

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/loopback"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/trustlegs"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// tlsDir is where scripts/peer-suites.sh mounts the run's test CA and the peer's leaf.
const tlsDir = "/peer-tls"

// outside ends every failure that means the test process is not where, or not how,
// scripts/peer-suites.sh runs it.
const outside = "the peer suite runs only on the peer network; run scripts/peer-suites.sh go"

// Peer is a TLS server on the address its name resolves to, serving the run's leaf.
type Peer struct {
	// Name is the one DNS name of the run's leaf, which the container's hosts entry
	// maps to its own address. A test that dials another port of the peer's address
	// names it with this.
	Name string
	// Target is the peer as a leg's target: its origin https://<Name>:<port>, its host
	// and port <Name>:<port>, and as its RootCAs the run's test CA alone.
	trustlegs.Target

	mu       sync.Mutex
	received []Request
}

// Request is what the peer keeps of one request it received.
type Request struct {
	// Method is the request's method.
	Method string
	// URL is the request target as the peer received it: the path and the query.
	URL *url.URL
	// Header is a clone of the request's header.
	Header http.Header
	// Body is the request's body as the peer received it, nil when it had none. The
	// handler reads the same bytes.
	Body []byte
}

// requests returns every request the peer received, in arrival order. A TLS
// handshake the client refused never reaches the handler, so it adds nothing.
func (p *Peer) requests() []Request {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]Request(nil), p.received...)
}

// Paths returns the path of every request the peer received, in arrival order.
func (p *Peer) Paths() []string {
	requests := p.requests()
	paths := make([]string, 0, len(requests))
	for _, r := range requests {
		paths = append(paths, r.URL.Path)
	}
	return paths
}

// Received fails the test unless the peer received exactly one request, and returns
// that request.
func (p *Peer) Received(t testing.TB) Request {
	t.Helper()
	requests := p.requests()
	if len(requests) != 1 {
		t.Fatalf("peernet: the peer received %v, want exactly one request", p.Paths())
	}
	return requests[0]
}

// refused fails the test unless err is the TLS verification failure of a client
// that does not trust the run's test CA (x509.UnknownAuthorityError, reachable
// through errors.As), and the peer received no request.
func (p *Peer) refused(t testing.TB, err error) {
	t.Helper()
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) {
		t.Fatalf("peernet: want a TLS verification failure against the test CA, got %v", err)
	}
	if paths := p.Paths(); len(paths) != 0 {
		t.Fatalf("peernet: the peer received %v, want no request", paths)
	}
}

// Reached fails the test unless the peer received a request for path, at any point
// in the sequence: that is the verdict of a leg that reaches the peer. err is what the
// leg returned, reported with the failure: the peer may answer in a way the leg
// refuses, so it is not itself the verdict.
func (p *Peer) Reached(t testing.TB, path string, err error) {
	t.Helper()
	paths := p.Paths()
	if !slices.Contains(paths, path) {
		t.Fatalf("peernet: the peer received %v, want a request for %s (the leg returned %v)", paths, path, err)
	}
}

func (p *Peer) record(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := *r.URL
		var body []byte
		if r.Body != nil && r.Body != http.NoBody {
			body, _ = io.ReadAll(r.Body)
			_ = r.Body.Close()
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		p.mu.Lock()
		p.received = append(p.received, Request{Method: r.Method, URL: &target, Header: r.Header.Clone(), Body: body})
		p.mu.Unlock()
		next.ServeHTTP(w, r)
	})
}

// Answering is Serve for a peer that answers every request with h.
func Answering(t testing.TB, h http.HandlerFunc) *Peer {
	t.Helper()
	return Serve(t, func(*Peer) http.Handler { return h })
}

// Replying is Serve for a peer that gives every request the one fixed answer a.
func Replying(t testing.TB, a loopback.Answer) *Peer {
	t.Helper()
	return Answering(t, a.ServeHTTP)
}

// Serve starts a peer on a free port of the address its name resolves to, serving
// the handler handler(peer) returns, and closes it when the test ends. Before it
// listens, it checks that the name resolves to exactly one address and that the SDK's
// own guard passes it and every other address of its /16 (guardedPeerAddress); before
// it serves, it dials the peer through the guard's dialer (dialGuarded). A network the
// guard refuses fails here, naming the address, rather than in every leg's test.
// Outside the peer network, with no /peer-tls, it fails and says how to run the suite;
// it never skips.
func Serve(t testing.TB, handler func(*Peer) http.Handler) *Peer {
	t.Helper()
	m, err := loadTLS()
	if err != nil {
		t.Fatalf("peernet: %v", err)
	}
	ln, addr, err := listen(t.Context(), m.name)
	if err != nil {
		t.Fatalf("peernet: %v", err)
	}
	host := net.JoinHostPort(m.name, strconv.Itoa(ln.Addr().(*net.TCPAddr).Port))
	if err := dialGuarded(t.Context(), host); err != nil {
		_ = ln.Close()
		t.Fatalf("peernet: %s resolves to %s: %v", m.name, addr, err)
	}
	p := &Peer{Name: m.name, Target: trustlegs.Target{URL: "https://" + host, Host: host, RootCAs: m.roots}}
	origin := loopback.Start(loopback.Options{
		Listener: ln,
		Handler:  p.record(handler(p)),
		TLS:      &tls.Config{Certificates: []tls.Certificate{m.leaf}, MinVersion: tls.VersionTLS12},
	})
	t.Cleanup(origin.Close)
	return p
}

// material is what scripts/peer-suites.sh mounts at /peer-tls, read.
type material struct {
	// roots holds the run's test CA alone.
	roots *x509.CertPool
	// leaf is the peer's certificate and key.
	leaf tls.Certificate
	// name is the leaf's one DNS name.
	name string
}

// loadTLS reads the run's test CA as a pool, the peer's leaf as a certificate, and
// the name the peer is served under from that leaf.
func loadTLS() (material, error) {
	if _, err := os.Stat(tlsDir); errors.Is(err, fs.ErrNotExist) {
		return material{}, fmt.Errorf("%s is missing: %s", tlsDir, outside)
	}
	caPEM, err := os.ReadFile(filepath.Join(tlsDir, "ca.pem"))
	if err != nil {
		return material{}, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return material{}, fmt.Errorf("%s/ca.pem holds no certificate", tlsDir)
	}
	leaf, err := tls.LoadX509KeyPair(filepath.Join(tlsDir, "leaf.pem"), filepath.Join(tlsDir, "leaf.key"))
	if err != nil {
		return material{}, err
	}
	name, err := leafName(leaf.Leaf)
	if err != nil {
		return material{}, err
	}
	return material{roots: roots, leaf: leaf, name: name}, nil
}

// leafName returns the one DNS name of leaf. A leaf that also names an IP address is
// refused: a leg that checked the certificate against the address it dialled instead
// of the name it was given would then pass.
func leafName(leaf *x509.Certificate) (string, error) {
	if len(leaf.DNSNames) != 1 || len(leaf.IPAddresses) != 0 {
		return "", fmt.Errorf("%s/leaf.pem names DNS %v and IP %v, want exactly one DNS name and no IP",
			tlsDir, leaf.DNSNames, leaf.IPAddresses)
	}
	return leaf.DNSNames[0], nil
}

// guardedPeerAddress returns the one address name resolves to, which must be IPv4 (the
// peer network is an IPv4 block, and the hosts entry maps the name to the container
// itself) and which the SDK's guard must pass together with every other address of its
// /16 (blockGuarded): a change of the SDK's blocked ranges that reaches any address the
// peer network can hand out then fails every run, not only the run whose /24 it happens
// to cover. The peer and the proxy listener bind only an address it returned.
func guardedPeerAddress(ctx context.Context, name string) (netip.Addr, error) {
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%s does not resolve (%w); %s", name, err, outside)
	}
	if len(addrs) != 1 || !addrs[0].Unmap().Is4() {
		return netip.Addr{}, fmt.Errorf("%s resolves to %v, want the container's one IPv4 address", name, addrs)
	}
	addr := addrs[0].Unmap()
	if err := blockGuarded(netip.PrefixFrom(addr, 16).Masked()); err != nil {
		return netip.Addr{}, fmt.Errorf("%s resolves to %s: %w", name, addr, err)
	}
	return addr, nil
}

// listen opens a listener on port 0 of the peer's address (guardedPeerAddress).
func listen(ctx context.Context, name string) (net.Listener, netip.Addr, error) {
	addr, err := guardedPeerAddress(ctx, name)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", net.JoinHostPort(addr.String(), "0"))
	if err != nil {
		return nil, netip.Addr{}, err
	}
	return ln, addr, nil
}

// dialGuarded dials host through the dialer the SDK's guarded legs use, which
// resolves it and refuses a blocked address before connecting; the connection is
// closed unused, and the server sees it as a handshake that never started.
func dialGuarded(ctx context.Context, host string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := resolvers.SSRFGuard(nil).DialContext(ctx, "tcp", host)
	if err != nil {
		return fmt.Errorf("dialling it through the SDK's SSRF guard failed: %w", err)
	}
	return conn.Close()
}

// blockGuarded reports the first address of block the SDK's guard refuses. It dials
// each address through the guard under a context that is already cancelled: the
// guard checks an address literal before it dials, so a refused address returns the
// guard's refusal and a passed one reaches the dial, which returns the cancellation
// without opening a connection.
func blockGuarded(block netip.Prefix) error {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dial := resolvers.SSRFGuard(nil).DialContext
	for a := block.Addr(); block.Contains(a); a = a.Next() {
		conn, err := dial(ctx, "tcp", net.JoinHostPort(a.String(), "443"))
		if conn != nil {
			_ = conn.Close()
		}
		if !errors.Is(err, context.Canceled) {
			return fmt.Errorf("the SDK's SSRF guard refuses %s, in the peer network's block %s: %v; "+
				"see STACK_BLOCK in scripts/peer-net.sh", a, block, err)
		}
	}
	return nil
}
