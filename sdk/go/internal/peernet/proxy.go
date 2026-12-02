package peernet

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/trustlegs"
)

// proxy counts the connections made to the address the proxy variables name. Its one
// expected connection is the canary's; no leg the SDK builds takes a proxy from the
// environment, so no leg may add to the count (unused).
type proxy struct {
	addr string
	// variables names the proxy variables scripts/peer-suites.sh sets to addr.
	variables []string
	count     atomic.Int64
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

// listenProxy listens on the address proxyAddress returns and counts, then closes,
// every connection it accepts. Before it returns, the listener must have counted the
// canary's request.
func listenProxy() (*proxy, error) {
	name, addr, variables, err := proxyAddress()
	if err != nil {
		return nil, err
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen on the proxy address %s: %w", addr, err)
	}
	p := &proxy{addr: addr, variables: variables}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			p.count.Add(1)
			_ = conn.Close()
		}
	}()
	if err := p.canary(name); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return p, nil
}

// canary is the positive control of every proxy check: it sends one request for the
// peer's name through a transport that takes its proxy from the environment
// (http.ProxyFromEnvironment, as Go's default transport does), and fails unless the
// listener counts that connection within a few seconds. The listener forwards nothing,
// so the request itself fails; only the count matters. Without it, a test process run
// without the proxy variables, or with a NO_PROXY that exempts the peer, would see no
// connection from any leg and pass every proxy check whatever the SDK did. The harness
// still reads no environment: the transport does, as a leg that took a proxy would.
func (p *proxy) canary(name string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	transport := &http.Transport{Proxy: http.ProxyFromEnvironment}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+name+"/", http.NoBody)
	if err != nil {
		return err
	}
	resp, reqErr := transport.RoundTrip(req)
	if reqErr == nil {
		_ = resp.Body.Close()
	}
	for deadline := time.Now().Add(5 * time.Second); p.count.Load() == 0 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if p.count.Load() == 0 {
		return fmt.Errorf("a transport that takes its proxy from the environment (http.ProxyFromEnvironment) "+
			"never connected to the proxy listener at %s (its request returned %v): the test process must "+
			"have %s set to http://%s and no NO_PROXY that exempts %s; %s",
			p.addr, reqErr, strings.Join(p.variables, ", "), p.addr, name, outside)
	}
	return nil
}

// proxyAddress returns the peer's name; the address the proxy variables name, the
// peer's own address (guardedPeerAddress) at the port /peer-tls/proxy.json gives; and
// those variables' names.
func proxyAddress() (string, string, []string, error) {
	m, err := loadTLS()
	if err != nil {
		return "", "", nil, err
	}
	raw, err := os.ReadFile(filepath.Join(tlsDir, "proxy.json"))
	if err != nil {
		return "", "", nil, fmt.Errorf("read the proxy contract (%w); %s", err, outside)
	}
	var c proxyContract
	if err := json.Unmarshal(raw, &c); err != nil || c.Port <= 0 || len(c.Variables) == 0 {
		return "", "", nil, fmt.Errorf("%s/proxy.json is %q, want a port and the proxy variables", tlsDir, raw)
	}
	addr, err := guardedPeerAddress(context.Background(), m.name)
	if err != nil {
		return "", "", nil, err
	}
	return m.name, net.JoinHostPort(addr.String(), strconv.Itoa(c.Port)), c.Variables, nil
}

// unused runs call and fails the test if the proxy listener accepted a connection
// meanwhile; otherwise it returns call's error.
func (p *proxy) unused(t trustlegs.TB, call func() error) error {
	t.Helper()
	before := p.count.Load()
	err := call()
	if n := p.count.Load() - before; n != 0 {
		t.Fatalf("peernet: the leg made %d connections to the proxy at %s, which %s name; "+
			"want none (the leg returned %v)", n, p.addr, strings.Join(p.variables, ", "), err)
	}
	return err
}
