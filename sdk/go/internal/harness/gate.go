package harness

import (
	"context"
	"sync"
	"testing"
)

// Gate holds the requests a peer receives for a path (Peer.Hold) until the test opens
// it: how a test keeps a first request in flight while it starts others, or ends the
// context of the caller that sent it, and then lets it be answered. The test's end
// opens it, and a held request whose client went away stops waiting, so no handler
// outlives its peer.
type Gate struct {
	reached     chan struct{}
	reachedOnce sync.Once
	open        chan struct{}
	openOnce    sync.Once
}

// NewGate returns a closed Gate, which the test's end opens.
func NewGate(tb testing.TB) *Gate {
	tb.Helper()
	g := &Gate{reached: make(chan struct{}), open: make(chan struct{})}
	tb.Cleanup(g.Open)
	return g
}

// Reached is closed once the first request the gate holds has arrived.
func (g *Gate) Reached() <-chan struct{} { return g.reached }

// Open lets every held request, and every later one, through. A second call does
// nothing.
func (g *Gate) Open() { g.openOnce.Do(func() { close(g.open) }) }

// pass marks a request's arrival and waits until the gate opens or ctx, the request's
// own, ends.
func (g *Gate) pass(ctx context.Context) {
	g.reachedOnce.Do(func() { close(g.reached) })
	select {
	case <-g.open:
	case <-ctx.Done():
	}
}
