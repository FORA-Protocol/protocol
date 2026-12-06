package harness

import (
	"slices"
	"sync"
	"testing"
	"time"
)

// epoch is where a Clock starts unless the test gives a time.
var epoch = time.Date(2026, time.May, 1, 12, 0, 0, 0, time.UTC)

// Clock is a clock a test moves. It starts at 2026-05-01T12:00:00Z unless the test
// gives a time. A test passes the method whose type an SDK clock parameter takes
// (Now, After).
type Clock struct {
	mu      sync.Mutex
	now     time.Time
	pending []timer
}

// timer is a channel After returned that the clock has not reached yet.
type timer struct {
	at time.Time
	ch chan time.Time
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

// After returns a channel that receives the clock's time once Advance has moved the
// clock d or more past now, as time.After does for the wall clock. A d of zero or less
// is due at once.
func (c *Clock) After(d time.Duration) <-chan time.Time {
	ch := make(chan time.Time, 1)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pending = append(c.pending, timer{at: c.now.Add(max(d, 0)), ch: ch})
	c.fire()
	return ch
}

// Advance moves the clock forward by d, and fires every timer of After that is due.
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	c.fire()
}

// Set moves the clock to at, backward as well as forward, for a test of a clock that
// steps back. It fires every timer of After that is due.
func (c *Clock) Set(at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = at
	c.fire()
}

// fire sends the time to each due timer and drops it. The caller holds mu.
func (c *Clock) fire() {
	c.pending = slices.DeleteFunc(c.pending, func(t timer) bool {
		if t.at.After(c.now) {
			return false
		}
		t.ch <- c.now // buffered, and sent once
		return true
	})
}

// Wall returns the real clock's time, for the test of a nil clock's default. It is the
// only read of the wall clock in a test file; the harness and the code under test read it
// too (a root certificate's validity window, the proxy listener's deadline, an SDK's
// default clock). A test of that default that sends nothing runs inside testing/synctest
// instead.
func Wall() time.Time { return time.Now() }
