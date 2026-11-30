package peernet

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/recorder"
)

// proxy counts the connections made to the address the proxy variables name. No leg
// the SDK builds takes a proxy from the environment, so it must stay at zero.
type proxy struct {
	addr string
	// variables names the proxy variables scripts/peer-suites.sh sets to addr.
	variables []string
	origin    *recorder.Origin
}

// proxyContract is /peer-tls/proxy.json, which scripts/peer-suites.sh writes: the
// port of the proxy address on the container's own address, and the proxy variables
// it sets to that address on the test process. The harness reads them from this file,
// the channel the leaf and the test CA come through, and reads no environment.
type proxyContract struct {
	Port      int      `json:"port"`
	Variables []string `json:"variables"`
}

var (
	proxyOnce sync.Once
	theProxy  *proxy
	errProxy  error
)

// watchProxy returns the process's proxy listener, started on first use. Go reads
// the proxy variables once per process, so one listener serves every test of the
// process; scripts/peer-suites.sh runs the peer packages one at a time (-p 1) so two
// processes never bind it at once.
func watchProxy() (*proxy, error) {
	proxyOnce.Do(func() { theProxy, errProxy = listenProxy() })
	return theProxy, errProxy
}

// listenProxy listens on the address proxyAddress returns and counts every connection
// it accepts, with the harness's counting origin. It lives as long as the process.
func listenProxy() (*proxy, error) {
	addr, variables, err := proxyAddress()
	if err != nil {
		return nil, err
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen on the proxy address %s: %w", addr, err)
	}
	return &proxy{addr: addr, variables: variables, origin: recorder.Serve(ln)}, nil
}

// proxyAddress returns the address the proxy variables name, the peer's own address at
// the port /peer-tls/proxy.json gives, and those variables' names.
func proxyAddress() (string, []string, error) {
	m, err := loadTLS()
	if err != nil {
		return "", nil, err
	}
	raw, err := os.ReadFile(filepath.Join(tlsDir, "proxy.json"))
	if err != nil {
		return "", nil, fmt.Errorf("read the proxy contract (run scripts/peer-suites.sh go): %w", err)
	}
	var c proxyContract
	if err := json.Unmarshal(raw, &c); err != nil || c.Port <= 0 || len(c.Variables) == 0 {
		return "", nil, fmt.Errorf("%s/proxy.json is %q, want a port and the proxy variables", tlsDir, raw)
	}
	addr, err := peerAddress(context.Background(), m.name)
	if err != nil {
		return "", nil, err
	}
	return net.JoinHostPort(addr.String(), strconv.Itoa(c.Port)), c.Variables, nil
}

// unused runs call and fails the test if the proxy listener accepted a connection
// meanwhile; otherwise it returns call's error.
func (p *proxy) unused(t TB, call func() error) error {
	t.Helper()
	before := p.origin.Accepted()
	err := call()
	if n := p.origin.Accepted() - before; n != 0 {
		t.Fatalf("peernet: the leg made %d connections to the proxy at %s, which %s name; "+
			"want none (the leg returned %v)", n, p.addr, strings.Join(p.variables, ", "), err)
	}
	return err
}
