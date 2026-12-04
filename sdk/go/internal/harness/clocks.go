package harness

import (
	"sync"
	"testing"
	"time"
)

// epoch is where a Clock starts unless the test gives a time.
var epoch = time.Date(2026, time.May, 1, 12, 0, 0, 0, time.UTC)

// Clock is a clock a test moves. It starts at 2026-05-01T12:00:00Z unless the test
// gives a time. A test passes the method whose type an SDK clock parameter takes
// (Now).
type Clock struct {
	mu  sync.Mutex
	now time.Time
}

// NewClock returns a Clock at at, or at the epoch when no time is given.
func NewClock(tb testing.TB, at ...time.Time) *Clock {
	tb.Helper()
	c := &Clock{now: epoch}
	if len(at) > 0 {
		c.now = at[0]
	}
	return c
}

// Now returns the clock's time.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Unix returns the clock's time as Unix seconds.
func (c *Clock) Unix() int64 { return c.Now().Unix() }

// Advance moves the clock forward by d.
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// Wall returns the real clock's time, for the test of a nil clock's default. It is the
// only read of the wall clock in a test file; the harness and the code under test read it
// too (a root certificate's validity window, the proxy listener's deadline, an SDK's
// default clock). A test of that default that sends nothing runs inside testing/synctest
// instead.
func Wall() time.Time { return time.Now() }
