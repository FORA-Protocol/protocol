package jitter_test

import (
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/jitter"
)

// TestWithin: every draw falls inside the range, both ends included, the draws
// differ, and a range whose upper end is not above its lower end gives the lower end.
func TestWithin(t *testing.T) {
	t.Parallel()
	lo, hi := 90*time.Second, 110*time.Second
	seen := map[time.Duration]bool{}
	for range 200 {
		d := jitter.Within(lo, hi)
		if d < lo || d > hi {
			t.Fatalf("Within(%v, %v) = %v, outside the range", lo, hi, d)
		}
		seen[d] = true
	}
	if len(seen) < 2 {
		t.Fatal("200 draws gave one duration; the draw is not random")
	}
	for _, c := range []struct{ lo, hi time.Duration }{{time.Minute, time.Minute}, {time.Minute, 0}, {0, -time.Second}} {
		if got := jitter.Within(c.lo, c.hi); got != c.lo {
			t.Errorf("Within(%v, %v) = %v, want %v", c.lo, c.hi, got, c.lo)
		}
	}
}
