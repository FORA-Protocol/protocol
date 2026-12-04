package resolvers

// Internal tests of the environment switches on the built-in WBA HTTP client. Their
// subject is SKIP_SSRF and ALLOW_INSECURE, which an SDK change removes, and these tests
// go with them: they are the one place besides the other switch tests of this package
// that the lint rule against setting the environment leaves out. They are in a file of
// their own so that the rule's exclusion names no test that is not about a switch.

import (
	"net/http"
	"testing"
)

// allowLoopbackForWiringTest temporarily empties the reserved-prefix table so a
// wiring test can reach a loopback origin THROUGH the real guarded client (whose
// dialer would otherwise refuse loopback — see TestGuardedWBAClientBlocksLoopback).
// It restores the table on cleanup. Only the tests of the environment switches, which
// need a plaintext origin that only loopback offers, take it.
func allowLoopbackForWiringTest(t *testing.T) {
	t.Helper()
	saved := ssrfBlockedPrefixes
	ssrfBlockedPrefixes = nil
	t.Cleanup(func() { ssrfBlockedPrefixes = saved })
}

// TestGuardedWBAClientAllowsPlaintextWhenOptedIn is the other half: a deployment
// serving directories over plaintext — a compose stack, an on-prem lab — sets the
// same flag it already sets for every other fetch, and the fetch proceeds. Without
// this the refusal above could be satisfied by a client that never fetches at all.
func TestGuardedWBAClientAllowsPlaintextWhenOptedIn(t *testing.T) {
	allowLoopbackForWiringTest(t)
	t.Setenv(envAllowInsecure, "1")
	origin := plainOrigin(t)
	origin.Dialled()

	status, err := guardedWBAStatus(t, nil, origin.URL)
	if err != nil {
		t.Fatalf("ALLOW_INSECURE set but the fetch was still refused: %v", err)
	}
	if status != http.StatusOK {
		t.Fatalf("StatusCode = %d, want 200", status)
	}
}

// TestGuardedWBAClientAddressGuardIsNotOptOutable pins the deliberate asymmetry
// with NewGuardedClientFromEnv. That client lets SKIP_SSRF switch its dial-time
// address pin off; this one must not, because the host it dials is attacker-chosen
// and unauthenticated. Adopting the scheme half of the env policy must not have
// dragged the address escape hatch along with it.
func TestGuardedWBAClientAddressGuardIsNotOptOutable(t *testing.T) {
	t.Setenv(envSkipSSRF, "1")
	t.Setenv(envAllowInsecure, "1")
	// No allowLoopbackForWiringTest: the address table stays in force, and the origin
	// fails the test if the client dials it.
	origin := plainOrigin(t)

	if _, err := guardedWBAStatus(t, nil, origin.URL); err == nil {
		t.Fatal("SKIP_SSRF disabled the address guard on the directory fetch; it must not be opt-outable here")
	}
}
