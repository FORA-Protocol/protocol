package core_test

// The sigwindow constructors, ClockWindow and MonotonicWindow.
//
// Behavioral expectations are ported from internal/sigwindow/window.go.

import (
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/core"
)

// TestClockWindow_TTLArithmetic pins that ClockWindow(now, ttl) returns
// created = now.Unix() and expires = now.Unix()+ttl.Seconds() — both derived
// from a single clock reading so created <= expires.
func TestClockWindow_TTLArithmetic(t *testing.T) {
	t.Parallel()
	const ttl = 5 * time.Minute
	fixed := time.Unix(1_700_000_000, 0)
	w := core.ClockWindow(func() time.Time { return fixed }, ttl)

	created, expires := w()
	if created != fixed.Unix() {
		t.Errorf("created = %d; want %d (now.Unix)", created, fixed.Unix())
	}
	wantExpires := fixed.Unix() + int64(ttl.Seconds())
	if expires != wantExpires {
		t.Errorf("expires = %d; want %d (now.Unix + ttl)", expires, wantExpires)
	}
}

// TestMonotonicWindow_NeverStampsAheadOfTheClock pins the fix for the forward
// shift: a burst of a thousand calls inside one frozen second stamps every one at
// the clock's time, so no signature is created in the future, and each window is
// exactly ttl. Uniqueness comes from the nonce, not from the window.
func TestMonotonicWindow_NeverStampsAheadOfTheClock(t *testing.T) {
	t.Parallel()
	const ttl = 5 * time.Minute
	frozen := time.Unix(1_700_000_000, 0)
	w := core.MonotonicWindow(func() time.Time { return frozen }, ttl)
	for i := range 1000 {
		created, expires := w()
		if created != frozen.Unix() || expires != frozen.Unix()+int64(ttl.Seconds()) {
			t.Fatalf("call %d = (%d, %d); want (%d, %d) — a signature stamped ahead of the clock",
				i, created, expires, frozen.Unix(), frozen.Unix()+int64(ttl.Seconds()))
		}
	}
}
