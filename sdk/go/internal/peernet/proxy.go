package peernet

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
)

// proxy counts the connections made to the address the proxy variables name. No leg
// the SDK builds takes a proxy from the environment, so it must stay at zero.
type proxy struct {
	addr  string
	count atomic.Int64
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
// every connection it accepts.
func listenProxy() (*proxy, error) {
	addr, err := proxyAddress()
	if err != nil {
		return nil, err
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen on the proxy address %s: %w", addr, err)
	}
	p := &proxy{addr: addr}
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
	return p, nil
}

// proxyAddress returns the host and port of PEER_PROXY, the address
// scripts/peer-suites.sh names in every proxy variable it sets. The script names
// those variables in PEER_PROXY_VARIABLES, and each must hold PEER_PROXY: a test
// process run without them would leave the listener unnamed.
func proxyAddress() (string, error) {
	want := os.Getenv("PEER_PROXY")
	names := strings.Fields(os.Getenv("PEER_PROXY_VARIABLES"))
	if want == "" || len(names) == 0 {
		return "", fmt.Errorf("PEER_PROXY is %q and PEER_PROXY_VARIABLES names %v, want both set "+
			"(run scripts/peer-suites.sh go)", want, names)
	}
	for _, name := range names {
		if got := os.Getenv(name); got != want {
			return "", fmt.Errorf("%s is %q, want PEER_PROXY, %q, in every one of %v "+
				"(run scripts/peer-suites.sh go)", name, got, want, names)
		}
	}
	u, err := url.Parse(want)
	if err != nil || u.Scheme != "http" || u.Port() == "" {
		return "", fmt.Errorf("PEER_PROXY is %q, want http://<address>:<port>", want)
	}
	return u.Host, nil
}

// unused runs call and fails the test if the proxy listener accepted a connection
// meanwhile; otherwise it returns call's error.
func (p *proxy) unused(t TB, call func() error) error {
	t.Helper()
	before := p.count.Load()
	err := call()
	if n := p.count.Load() - before; n != 0 {
		t.Fatalf("peernet: the leg made %d connections to the proxy at %s, which the environment names; "+
			"want none (the leg returned %v)", n, p.addr, err)
	}
	return err
}
