package harness

import (
	"net/http"
	"testing"
)

// ClientOver returns the client a user builds over a transport of their own, such as a
// signing transport the SDK built, for a test that drives a plain Connect client or an
// SDK option that takes a client. Build the transport over OwnClient's Transport to reach
// a peer.
func ClientOver(tb testing.TB, rt http.RoundTripper) *http.Client {
	tb.Helper()
	return &http.Client{Transport: rt}
}
