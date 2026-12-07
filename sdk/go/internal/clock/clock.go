// Package clock supplies the wall clock where a caller left the SDK's clock input
// unset, so a check never skips freshness for want of one.
package clock

import "time"

// At is instant, or the wall clock when instant is the zero value.
func At(instant time.Time) time.Time {
	if instant.IsZero() {
		return time.Now()
	}
	return instant
}

// Or is now, or time.Now when now is nil.
func Or(now func() time.Time) func() time.Time {
	if now == nil {
		return time.Now
	}
	return now
}
