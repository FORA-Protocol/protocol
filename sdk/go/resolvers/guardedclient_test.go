package resolvers_test

// The guarded client has no switch: its two checks, the address check and the https-only
// scheme check, are always on. Every refused row of the shared address corpus is refused
// with the token the row records, and a plaintext URL with scheme_refused, and a server on
// a reserved address standing in for the target records that no connection was made. This
// is the Go replay of the corpus's refused rows through the guarded client; its accepted
// rows are public addresses, which a guarded client would dial, so they stay at the
// classifier. That no SDK code reads SKIP_SSRF or ALLOW_INSECURE is held by the structural
// guard in sdk/go/internal/envguard, not by a test that sets them.

import (
	"net"
	"strings"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// refusedWith asserts that GET url is refused with outcome, "refused:<token>", by the
// token the refusal carries.
func refusedWith(t *testing.T, client harness.Doer, url, outcome string) {
	t.Helper()
	err := resolvers.GuardedGetForTest(t, client, url)
	if got := vectorio.Outcome(helpers.RefusalReason(err)); got != outcome {
		t.Fatalf("GET %s: refused as %s (%v), want %s", url, got, err, outcome)
	}
}

// portOf returns the port of a Blocked server, which the reserved rows take as their own.
func portOf(t *testing.T, blocked *harness.Blocked) string {
	t.Helper()
	_, port, err := net.SplitHostPort(blocked.Host)
	if err != nil {
		t.Fatalf("the blocked server's address %q: %v", blocked.Host, err)
	}
	return port
}

func TestGuardedClient_RefusesEveryReservedRowAndAPlaintextURL(t *testing.T) {
	origin := harness.NewBlocked(t, harness.Plain())
	port := portOf(t, origin)
	// The deprecated name returns the same client, so it is held to the same refusals.
	for _, client := range []harness.Doer{resolvers.NewGuardedClient(), resolvers.NewGuardedClientFromEnv()} {
		for _, row := range resolvers.ReservedRowsForTest(t) {
			refusedWith(t, client, resolvers.ReservedURLForTest(row.Addr, port), row.Outcome)
		}
		// A plaintext URL for an address the address check also refuses: only the
		// token tells the two checks apart.
		refusedWith(t, client, origin.URL+"/", "refused:scheme_refused")
	}
	// The server's teardown fails the test if a refused target was ever dialed.
}

// TestGuardedClientRefusesEveryAnswerAlike: the address check refuses a host with one
// token and one message, whether its answer is a reserved address or there is no answer,
// so the refusal tells a caller nothing about the host's DNS. localhost answers with
// loopback addresses; a name under .invalid (RFC 6761) has no answer. The two errors are
// compared with the host replaced, the only part a caller supplied. The reserved answer
// is the blocked server's own address, so a check that let it through would reach the
// server. Go cannot give a name an answer with no address without a resolver of its own,
// which nothing passes the guard, so that case is pinned in Python and TypeScript only.
func TestGuardedClientRefusesEveryAnswerAlike(t *testing.T) {
	origin := harness.NewBlocked(t)
	port := portOf(t, origin)
	client := resolvers.NewGuardedClient()
	const placeholder = "HOST"
	hosts := []string{"localhost", "no-answer.invalid"}
	messages := make([]string, 0, len(hosts))
	for _, host := range hosts {
		err := resolvers.GuardedGetForTest(t, client, "https://"+host+":"+port+"/")
		if got := helpers.RefusalReason(err); got != "address_refused" {
			t.Errorf("GET %s: refused as %q (%v), want address_refused", host, got, err)
		}
		messages = append(messages, strings.ReplaceAll(err.Error(), host, placeholder))
	}
	if messages[0] != messages[1] {
		t.Errorf("a reserved answer and no answer are refused differently:\n%s\n%s", messages[0], messages[1])
	}
}

// TestGuardedClientNoProxyTunnel: a proxy does not take a dial around the address pin.
// SSRFGuard drops a Proxy set on the transport it is given, and the transport it builds
// has none, so it never consults HTTP(S)_PROXY (which net/http reads once per process,
// so setting it in a test would depend on the order the tests run in). Through the
// guarded transport, a request for a reserved target with a proxy set on the base is
// refused for the target: a transport that kept the proxy would dial the proxy, and the
// refusal would name the proxy's address instead.
func TestGuardedClientNoProxyTunnel(t *testing.T) {
	base := harness.GuardedBase(t, harness.BaseProxy("http://127.0.0.1:3128"))
	if resolvers.SSRFGuard(base).Proxy != nil {
		t.Error("SSRFGuard kept the base transport's Proxy")
	}
	if resolvers.SSRFGuard(nil).Proxy != nil {
		t.Error("SSRFGuard(nil) built a transport with a Proxy")
	}
	if base.Proxy == nil {
		t.Error("SSRFGuard cleared the caller's own transport; it must work on a clone")
	}

	err := resolvers.GuardedGetForTest(t, harness.ClientOver(t, resolvers.NewGuardedTransport(base)), "https://10.0.0.1/")
	if !strings.Contains(err.Error(), `refusing to dial "10.0.0.1"`) {
		t.Errorf("refusal = %v, want it to name the target 10.0.0.1 and not the proxy", err)
	}
}
