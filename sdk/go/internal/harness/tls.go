package harness

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// tlsDir is where scripts/peer-suites.sh mounts the run's test CA and the leaf of the cast.
const tlsDir = "/peer-tls"

// Outside ends every failure that means the test process is not where, or not how,
// scripts/peer-suites.sh runs it.
const Outside = "a test that sends a request runs only on the peer network; run scripts/peer-suites.sh go"

// trusting is the TLS client configuration of every client the harness builds: it trusts
// roots and nothing else, and speaks TLS 1.2 or later.
func trusting(roots *x509.CertPool) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
}

// material is what scripts/peer-suites.sh mounts at /peer-tls, read.
type material struct {
	// roots holds the run's test CA alone.
	roots *x509.CertPool
	// leaf is the cast's certificate and key.
	leaf tls.Certificate
	// names are the DNS names the leaf carries, which are the hosts of the cast.
	names []string
}

// loadTLS reads the run's test CA as a pool and the leaf as a certificate with the
// names it proves. It fails, naming the script to run, outside the peer network.
func loadTLS() (material, error) {
	if _, err := os.Stat(tlsDir); errors.Is(err, fs.ErrNotExist) {
		return material{}, fmt.Errorf("%s is missing: %s", tlsDir, Outside)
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
	names, err := leafNames(leaf.Leaf)
	if err != nil {
		return material{}, err
	}
	return material{roots: roots, leaf: leaf, names: names}, nil
}

// leafNames returns the DNS names of leaf. A leaf that also names an IP address is
// refused: a leg that checked the certificate against the address it dialled instead
// of the name it was given would then pass.
func leafNames(leaf *x509.Certificate) ([]string, error) {
	if len(leaf.DNSNames) == 0 || len(leaf.IPAddresses) != 0 {
		return nil, fmt.Errorf("%s/leaf.pem names DNS %v and IP %v, want DNS names and no IP",
			tlsDir, leaf.DNSNames, leaf.IPAddresses)
	}
	return leaf.DNSNames, nil
}

// hostOf returns the host of the cast member name ("exchange-a" is exchange-a.fora.test).
// The leaf must prove it.
func (m material) hostOf(name string) (string, error) {
	host := name + "." + network.Domain
	if !slices.Contains(m.names, host) {
		return "", fmt.Errorf("the run's leaf names %s, not %s; %s", strings.Join(m.names, ", "), host, Outside)
	}
	return host, nil
}

// addressOf returns the one IPv4 address host resolves to: the peer network is an IPv4
// block, and the run's hosts file maps every name of the cast to the container itself.
func addressOf(ctx context.Context, host string) (netip.Addr, error) {
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%s does not resolve (%w); %s", host, err, Outside)
	}
	if len(addrs) != 1 || !addrs[0].Unmap().Is4() {
		return netip.Addr{}, fmt.Errorf("%s resolves to %v, want the container's one IPv4 address", host, addrs)
	}
	return addrs[0].Unmap(), nil
}
