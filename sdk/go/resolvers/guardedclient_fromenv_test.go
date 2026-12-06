package resolvers_test

// Real-dial tests for the SSRF-guarded HTTP client factory. The client has
// two guards and no switch: the dial-time address guard refuses a reserved address, and
// the scheme guard refuses plaintext http. Each test isolates one of them, by a target
// that only that guard can refuse. The guarded origin is a server that counts the
// connections it is sent and fails its test if it was dialled, so a refusal is a count
// of none.

import (
	"net/http"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// TestGuardedClientBlocksLoopbackByDefault: the deprecated alias keeps the address guard
// on, and the origin is https so the scheme guard is not the refuser.
func TestGuardedClientBlocksLoopbackByDefault(t *testing.T) {
	srv := harness.NewBlocked(t)

	_, err := harness.Status(t, resolvers.NewGuardedClientFromEnv(), srv.URL)
	stack.RequireGuardRefusal(t, err, srv, "address_refused")
}

// TestRefusesHTTPByDefault: a plaintext http:// target is refused for its SCHEME. The
// target is a peer, whose address the address guard passes, so only the https-only
// scheme policy can be the refuser; the control GET of the same peer over https is
// reached.
func TestRefusesHTTPByDefault(t *testing.T) {
	peer := harness.NewPeer(t)
	client := resolvers.NewGuardedClientWithRootCAs(peer.Trust)

	_, err := harness.Status(t, client, "http://"+peer.Host)
	if got := helpers.RefusalReason(err); got != "scheme_refused" {
		t.Fatalf("the plaintext GET: err = %v, reason %q, want scheme_refused", err, got)
	}
	if n := peer.Connections(); n != 0 {
		t.Fatalf("the plaintext GET opened %d connections to the peer, want none", n)
	}
	status, err := harness.Status(t, client, peer.URL)
	if err != nil {
		t.Fatalf("the https GET of the same peer: %v", err)
	}
	if status != http.StatusNotFound {
		t.Fatalf("StatusCode = %d, want the peer's unanswered 404", status)
	}
}
