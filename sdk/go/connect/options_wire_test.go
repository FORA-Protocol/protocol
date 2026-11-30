package connect_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// The knobs the tier below `connect` already had and the client had no way to
// reach. Each is asserted on the WIRE — the bytes the peer sees, or the outcome a
// bound produces — because an assertion that an option set a field would pass
// against a client that then dropped it, which is the defect these close.

// A supplied signing window reaches the emitted Signature-Input, so a deployment
// with its own freshness policy gets the TTL it configured rather than the SDK's
// five-minute default. The response is deliberately not a valid Connect reply:
// the request has already been signed and sent by the time it is read, which is
// the only thing under test.
func TestWithSignWindow_ReachesTheEmittedSignature(t *testing.T) {
	const created, expires = 1_700_000_000, 1_700_000_030

	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Signature-Input")
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	sig := newSigningFixture(t)
	client := foraconnect.NewClient(srv.URL,
		foraconnect.WithSigner(sig.signer), foraconnect.WithSignatureAgent("https://agent.test"),
		foraconnect.WithSignWindow(func() (int64, int64) { return created, expires }),
	)
	// The call fails at the response; the signature was already on the wire.
	_, _ = client.Discover(context.Background(), &forav1.ResourceQuery{Uris: []string{"https://a.test/x"}})

	if got == "" {
		t.Fatal("no Signature-Input reached the peer; the request was not signed")
	}
	for _, want := range []string{"created=1700000000", "expires=1700000030"} {
		if !strings.Contains(got, want) {
			t.Errorf("Signature-Input = %q, want it to carry %s", got, want)
		}
	}
}

// Without the option the SDK's own default still applies, so the window is a
// default and not a requirement.
func TestSignWindow_DefaultsWhenUnset(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Signature-Input")
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	sig := newSigningFixture(t)
	client := foraconnect.NewClient(
		srv.URL,
		foraconnect.WithSigner(sig.signer),
		foraconnect.WithSignatureAgent("https://agent.test"),
	)
	_, _ = client.Discover(context.Background(), &forav1.ResourceQuery{Uris: []string{"https://a.test/x"}})

	if !strings.Contains(got, "created=") || !strings.Contains(got, "expires=") {
		t.Errorf("Signature-Input = %q, want a stamped window from the default", got)
	}
}

// The defaults the two options move are the resolvers tier's own, so a caller
// reading either constant gets the value the client actually runs with.
func TestContentBounds_DefaultToTheResolversTierValues(t *testing.T) {
	if resolvers.DefaultContentTimeout != 30*time.Second {
		t.Errorf("DefaultContentTimeout = %v", resolvers.DefaultContentTimeout)
	}
	if resolvers.DefaultMaxContentBytes != 8<<20 {
		t.Errorf("DefaultMaxContentBytes = %d", resolvers.DefaultMaxContentBytes)
	}
}
