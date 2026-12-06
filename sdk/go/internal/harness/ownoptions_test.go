package harness_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

func TestPanickingTransportPanicsWithItsValueOnEveryRequest(t *testing.T) {
	client := harness.OwnClient(t, harness.Target{}, harness.PanickingTransport("exploded"))
	for range 2 {
		func() {
			defer func() {
				if got := recover(); got != "exploded" {
					t.Fatalf("recovered %v, want the panic value", got)
				}
			}()
			_, _ = harness.Status(t, client, "https://peer.fora.test/")
			t.Fatal("the request returned instead of panicking")
		}()
	}
}

func TestRecordingClientRecordsEachURLAndAnswersWithoutDialling(t *testing.T) {
	var rec harness.Recorder
	answer := harness.JSON(map[string]int{"n": 1}).WithStatus(http.StatusAccepted).WithHeader("X-Test", "a")
	client := harness.OwnClient(t, harness.Target{}, harness.Recording(&rec, answer))

	code, err := harness.Status(t, client, "https://one.example/a?b=1")
	if err != nil || code != http.StatusAccepted {
		t.Fatalf("first = %d, %v, want 202", code, err)
	}
	if _, err := harness.Status(t, client, "https://two.example/"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(rec.URLs(), " "); got != "https://one.example/a?b=1 https://two.example/" {
		t.Fatalf("recorded %q, want both URLs in order", got)
	}
}

func TestPeerAnswerWithoutContentTypeSendsNone(t *testing.T) {
	peer := harness.NewPeer(t)
	peer.Route("/typed", harness.Bytes([]byte("<html>x</html>")))
	peer.Route("/untyped", harness.Bytes([]byte("<html>x</html>")).WithoutContentType())
	client := harness.OwnClient(t, peer.Target)
	for path, wantType := range map[string]bool{"/typed": true, "/untyped": false} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, peer.URLFor(path), http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if err := resp.Body.Close(); err != nil {
			t.Fatal(err)
		}
		if _, has := resp.Header["Content-Type"]; has != wantType {
			t.Fatalf("%s: Content-Type present = %v (%v), want %v", path, has, resp.Header["Content-Type"], wantType)
		}
	}
}

func TestBlockedRespondingAnswersWhatItIsGiven(t *testing.T) {
	blocked := harness.NewBlocked(t, harness.Plain(),
		harness.Responding(harness.Bytes([]byte("x")).WithStatus(http.StatusTeapot)))
	blocked.Dialled()
	code, err := harness.Status(t, harness.OwnClient(t, blocked.Target), blocked.URL)
	if err != nil || code != http.StatusTeapot {
		t.Fatalf("status = %d, %v, want 418", code, err)
	}
	if blocked.Connections() == 0 {
		t.Fatal("the blocked address counted no connection from a client that dialled it")
	}
}

func TestGuardOverAProxiedBaseDropsTheProxyAndRefusesTheBlockedAddressWithItsOwnRefusal(t *testing.T) {
	blocked := harness.NewBlocked(t)
	base := harness.GuardedBase(t, harness.BaseProxy("http://127.0.0.1:9"))
	if base.Proxy == nil {
		t.Fatal("the proxied base carries no proxy: the guard check below proves nothing")
	}
	guarded := resolvers.SSRFGuard(base)
	if guarded.Proxy != nil {
		t.Fatal("the guard left the base's proxy installed")
	}
	_, err := harness.StatusOver(t, guarded, blocked.URL)
	stack.RequireGuardRefusal(t, err, blocked, "address_refused")
}

func TestGuardOverADialingBaseDropsTheDialerAndRefusesTheBlockedAddressWithItsOwnRefusal(t *testing.T) {
	blocked := harness.NewBlocked(t)
	base := harness.DialingBase(blocked.Trust)
	if base.DialTLSContext == nil || base.TLSClientConfig == nil {
		t.Fatal("the dialing base carries no dialer or TLS settings: the guard check below proves nothing")
	}
	guarded := resolvers.SSRFGuard(base)
	if guarded.DialTLSContext != nil {
		t.Fatal("the guard left the base's TLS dialer installed")
	}
	_, err := harness.StatusOver(t, guarded, blocked.URL)
	stack.RequireGuardRefusal(t, err, blocked, "address_refused")
}

func TestCallGetAndGetOverSendAGETToTheTargetsPath(t *testing.T) {
	peer := harness.NewPeer(t)
	peer.Route("/guarded", harness.Bytes(nil))
	c := harness.Call{T: t, Target: peer.Target, Roots: peer.Trust}
	if err := c.Get(harness.OwnClient(t, peer.Target), "/guarded"); err != nil {
		t.Fatalf("Get: %v", err)
	}
	if err := c.GetOver(resolvers.SSRFGuard(harness.GuardedBase(t, harness.BaseRoots(c.Roots))), "/guarded"); err != nil {
		t.Fatalf("GetOver: %v", err)
	}
	if got := strings.Join(peer.Paths(), " "); got != "/guarded /guarded" {
		t.Fatalf("paths = %q, want the two requests", got)
	}
}

func TestPeerTrustingBaseReachesThePeerOnlyWithItsRoots(t *testing.T) {
	peer := harness.NewPeer(t)
	peer.Answer(harness.Bytes(nil))
	trusting := harness.GuardedBase(t, harness.BaseRoots(peer.Trust))
	if code, err := harness.StatusOver(t, resolvers.SSRFGuard(trusting), peer.URL); err != nil || code != http.StatusOK {
		t.Fatalf("with its roots: %d, %v, want 200", code, err)
	}
	bare := harness.GuardedBase(t, harness.BaseRoots(nil))
	_, err := harness.StatusOver(t, resolvers.SSRFGuard(bare), peer.URL)
	if err == nil {
		t.Fatal("a base with no roots reached the peer")
	}
}

func TestPeerSupplyGivesTheOwnClientOnlyWhenAsked(t *testing.T) {
	peer := harness.NewPeer(t)
	peer.Answer(harness.Bytes(nil))
	if harness.Supply(t, peer.Target, false).Client() != nil {
		t.Fatal("a row that supplies no client got one")
	}
	client := harness.Supply(t, peer.Target, true).Client()
	if client == nil {
		t.Fatal("a row that supplies a client got none")
	}
	if code, err := harness.Status(t, client, peer.URL); err != nil || code != http.StatusOK {
		t.Fatalf("the supplied client: %d, %v, want 200 from the peer it trusts", code, err)
	}
}
