package harness

import (
	"context"
	"sync"
	"testing"
	"time"
)

// Gate holds the requests a peer receives for a path (Peer.Hold) until the test opens
// it: how a test keeps a first request in flight while it starts others, or ends the
// context of the caller that sent it, and then lets it be answered. It counts the
// requests that arrive (Arrived), so a test knows how many are in flight before it
// opens. The test's end opens it, and a held request whose client went away stops
// waiting, so no handler outlives its peer.
type Gate struct {
	mu      sync.Mutex
	arrived int
	// counts holds a channel for each count a test waits on, closed once that many
	// requests have arrived.
	counts   map[int]chan struct{}
	open     chan struct{}
	openOnce sync.Once
}

// NewGate returns a closed Gate, which the test's end opens.
func NewGate(tb testing.TB) *Gate {
	tb.Helper()
	g := &Gate{counts: map[int]chan struct{}{}, open: make(chan struct{})}
	tb.Cleanup(g.Open)
	return g
}

// Arrived is closed once n requests for the path the gate holds have arrived, held or,
// after Open, let through.
func (g *Gate) Arrived(n int) <-chan struct{} {
	g.mu.Lock()
	defer g.mu.Unlock()
	ch, ok := g.counts[n]
	if !ok {
		ch = make(chan struct{})
		g.counts[n] = ch
		if g.arrived >= n {
			close(ch)
		}
	}
	return ch
}

// Reached is closed once the first request the gate holds has arrived: Arrived(1).
func (g *Gate) Reached() <-chan struct{} { return g.Arrived(1) }

// Open lets every held request, and every later one, through. A second call does
// nothing.
func (g *Gate) Open() { g.openOnce.Do(func() { close(g.open) }) }

// pass counts a request's arrival and waits until the gate opens or ctx, the request's
// own, ends.
func (g *Gate) pass(ctx context.Context) {
	g.mu.Lock()
	g.arrived++
	if ch, ok := g.counts[g.arrived]; ok {
		close(ch)
	}
	g.mu.Unlock()
	select {
	case <-g.open:
	case <-ctx.Done():
	}
}

// JoinWindow is how long a test lets a call run while the read it must wait for is held
// at a Gate. A call that waits cannot answer within it; one that starts late finds what
// the read cached, so a slow start never fails a test.
const JoinWindow = 200 * time.Millisecond

// RequireWaiting fails tb when the call behind done answers within JoinWindow, while the
// read it must wait for is held.
func RequireWaiting[T any](tb testing.TB, done <-chan T) {
	tb.Helper()
	select {
	case v := <-done:
		tb.Fatalf("a call answered while the read it must wait for was held: %v", v)
	case <-time.After(JoinWindow):
	}
}
