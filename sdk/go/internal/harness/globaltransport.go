package harness

import (
	"net/http"
	"testing"
)

// TrustOnDefaultTransport makes the process-wide http.DefaultTransport trust the target's
// certificate for the test, and restores it when the test ends. A test of "no leg the SDK
// builds reads the global transport" calls it, so a leg that did would accept a
// certificate it must refuse: the legs the SDK builds trust the system pool, and the
// target's certificate chains to the run's test CA alone. The test changes a process-wide
// value, so it must not run in parallel.
func TrustOnDefaultTransport(tb testing.TB, t Target) {
	tb.Helper()
	global, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		tb.Fatalf("harness: http.DefaultTransport is %T, want *http.Transport", http.DefaultTransport)
	}
	saved := global.TLSClientConfig
	global.TLSClientConfig = trusting(t.Trust)
	tb.Cleanup(func() { global.TLSClientConfig = saved })
}
