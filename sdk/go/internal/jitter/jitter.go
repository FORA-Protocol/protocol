// Package jitter draws the random durations the SDK spreads its timers with, so no
// two of them synchronise. The draw comes from crypto/rand: the repository's lint
// refuses math/rand.
package jitter

import (
	"crypto/rand"
	"math/big"
	"time"
)

// Within returns a uniform random duration in [lo, hi]. It returns lo when hi is
// not above lo, and the midpoint of the range in the unlikely case that the random
// source fails.
func Within(lo, hi time.Duration) time.Duration {
	if hi <= lo {
		return lo
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(hi-lo)+1))
	if err != nil {
		return lo + (hi-lo)/2
	}
	return lo + time.Duration(n.Int64())
}
