//go:build peernet

package connect_test

// The offer-derived leg's refusals of what a live Exchange answers, on the peer network.

import (
	"context"
	"net/http"
	"strings"
	"testing"

	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/peernet"
)

// A FORA call is never legitimately redirected. Following one would re-sign the
// caller's request for a target the peer chose — after the endpoint check had
// already passed, which is the window that check exists to close.
func TestPeerReportUsage_RefusesRedirectAndNeverContactsTheTarget(t *testing.T) {
	target := peernet.Serve(t, peernet.NotFound)
	// The Exchange answers the RPC with a redirect to somewhere else.
	peer, _ := manifestPeer(t, http.RedirectHandler(target.URL+"/stolen", http.StatusFound))

	err := reportUsageAt(context.Background(), t, peer, peer.Host)
	if err == nil {
		t.Fatal("expected the redirect to be refused")
	}
	if !strings.Contains(err.Error(), "never redirected") {
		t.Errorf("error = %v, want the redirect refusal", err)
	}
	if paths := target.Paths(); len(paths) != 0 {
		t.Errorf("redirect target received %v; a signed call must never follow one", paths)
	}
}

// A peer that answers and says no is a REFUSAL, and it reaches the caller as the
// same typed error the pre-send checks produce — one verb, one error type,
// however it failed. Before this the same method returned two unrelated types
// depending on where it failed.
func TestPeerReportUsage_PeerRefusalIsATypedCallError(t *testing.T) {
	peer, _ := manifestPeer(t, refusal{
		status: http.StatusForbidden, contentType: "application/json",
		body: `{"code":"permission_denied","message":"no"}`,
	}.answer())

	cerr := callErrorFrom(t, reportUsageAt(context.Background(), t, peer, peer.Host))
	if cerr.Kind != foraconnect.CallRefused {
		t.Errorf("kind = %v, want CallRefused for a peer that answered", cerr.Kind)
	}
	if cerr.ReasonOf() == "" {
		t.Error("a refusal must carry a machine-readable reason")
	}
}
