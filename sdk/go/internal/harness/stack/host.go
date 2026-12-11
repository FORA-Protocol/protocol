package stack

import (
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// Host is s as the SDK's typed host, for a host of the peer network or the cast that a
// test names: a peer's Host or Name, harness.AgentHost, or a fixture's own. A name that
// does not parse fails the test, so a typo in a fixture never becomes the zero Host.
func Host(tb testing.TB, s string) helpers.Host {
	tb.Helper()
	h, err := helpers.ParseHost(s)
	if err != nil {
		tb.Fatalf("stack: host %q: %v", s, err)
	}
	return h
}
