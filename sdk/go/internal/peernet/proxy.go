package peernet

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
)

// proxyVariables are the proxy variables scripts/peer-suites.sh sets on the peer
// test process, each naming one listener: Go's http.ProxyFromEnvironment reads the
// first two (in either case), and the other runtimes read the rest.
var proxyVariables = []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"}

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

// listenProxy listens on the address the proxy variables name and counts, then
// closes, every connection it accepts.
func listenProxy() (*proxy, error) {
	want := os.Getenv(proxyVariables[0])
	for _, name := range proxyVariables {
		if got := os.Getenv(name); got == "" || got != want {
			return nil, fmt.Errorf("%s is %q, want every one of %v set to the one proxy URL "+
				"(run scripts/peer-suites.sh go)", name, got, proxyVariables)
		}
	}
	u, err := url.Parse(want)
	if err != nil || u.Scheme != "http" || u.Port() == "" {
		return nil, fmt.Errorf("the proxy variables name %q, want http://<address>:<port>", want)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", u.Host)
	if err != nil {
		return nil, fmt.Errorf("listen on the proxy address %s: %w", u.Host, err)
	}
	p := &proxy{addr: u.Host}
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
