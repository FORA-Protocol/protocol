package harness_test

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// TestPeerAddressPassesTheSDKGuard is the precondition of every test that sends a
// request: the SDK's SSRF guard passes the peer's address and every other address of its
// /16, so a change of the guard's blocked ranges fails every run, not only the run whose
// /24 it covers.
func TestPeerAddressPassesTheSDKGuard(t *testing.T) {
	peer := harness.NewPeer(t)
	host, _, err := net.SplitHostPort(peer.Host)
	if err != nil {
		t.Fatal(err)
	}
	addrs, err := net.DefaultResolver.LookupNetIP(t.Context(), "ip", host)
	if err != nil || len(addrs) != 1 {
		t.Fatalf("%s resolves to %v (%v), want one address", host, addrs, err)
	}
	block := netip.PrefixFrom(addrs[0].Unmap(), 16).Masked()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	dial := resolvers.SSRFGuard(nil).DialContext
	for a := block.Addr(); block.Contains(a); a = a.Next() {
		conn, err := dial(ctx, "tcp", net.JoinHostPort(a.String(), "443"))
		if conn != nil {
			_ = conn.Close()
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("the SDK's SSRF guard refuses %s, in the peer network's block %s: %v; "+
				"see STACK_BLOCK in scripts/peer-net.sh", a, block, err)
		}
	}
}

func TestPeerAnswersEveryPathWithItsAnswerAndEachRouteWithItsOwn(t *testing.T) {
	peer := harness.AnsweringPeer(t, harness.Bytes([]byte("all")).WithStatus(http.StatusTeapot))
	peer.Route("/one", harness.JSON(map[string]int{"n": 1}).WithHeader("X-Test", "a").WithHeader("X-Test", "b"))

	if r := get(t, peer.Target, peer.URLFor("/other")); r.Status != http.StatusTeapot || string(r.Body) != "all" {
		t.Fatalf("/other = %d %q, want 418 \"all\"", r.Status, r.Body)
	}
	one := get(t, peer.Target, peer.URLFor("/one"))
	if got := one.Header.Values("X-Test"); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("X-Test = %v, want the two lines a and b", got)
	}
	if string(one.Body) != `{"n":1}` {
		t.Fatalf("/one body = %q, want the JSON of the value", one.Body)
	}
}

func TestPeerRecordsTheRequestsInOrderAndCountsTheConnections(t *testing.T) {
	peer := harness.NewPeer(t)
	get(t, peer.Target, peer.URLFor("/first"))
	get(t, peer.Target, peer.URLFor("/second"))
	if got := strings.Join(peer.Paths(), " "); got != "/first /second" {
		t.Fatalf("paths = %q, want /first /second", got)
	}
	if peer.Handshakes() == 0 || peer.Connections() == 0 {
		t.Fatalf("handshakes %d, connections %d, want both counted", peer.Handshakes(), peer.Connections())
	}
}

func TestPeerHoldsAPathAtItsGateUntilTheGateOpens(t *testing.T) {
	peer := harness.AnsweringPeer(t, harness.Bytes([]byte("free")))
	peer.Route("/held", harness.Bytes([]byte("before")))
	gate := harness.NewGate(t)
	peer.Hold("/held", gate)
	if r := get(t, peer.Target, peer.URLFor("/other")); string(r.Body) != "free" {
		t.Fatalf("/other = %q, want a path the gate does not hold answered at once", r.Body)
	}
	answered := getLater(t, peer.Target, peer.URLFor("/held"))
	<-gate.Reached()
	if got := strings.Join(peer.Paths(), " "); got != "/other /held" {
		t.Fatalf("paths = %q, want the held request recorded on arrival", got)
	}
	if body, ok := answeredYet(answered); ok {
		t.Fatalf("/held = %q before the gate opened", body)
	}
	peer.Route("/held", harness.Bytes([]byte("after")))
	gate.Open()
	if body := <-answered; body != "after" {
		t.Fatalf("/held = %q, want the answer the path has when the gate opens", body)
	}
}

// TestGateCountsTheRequestsThatArrive: Arrived(n) is closed once n requests for the
// held path have arrived, and not before, whether the test asks for it before or after
// they arrive; each of them stays held until the gate opens.
func TestGateCountsTheRequestsThatArrive(t *testing.T) {
	peer := harness.AnsweringPeer(t, harness.Bytes([]byte("held")))
	gate := harness.NewGate(t)
	peer.Hold("/held", gate)
	second := gate.Arrived(2)
	first := getLater(t, peer.Target, peer.URLFor("/held"))
	<-gate.Arrived(1)
	if closed(second) {
		t.Fatal("Arrived(2) was closed when one request had arrived")
	}
	then := getLater(t, peer.Target, peer.URLFor("/held"))
	<-second
	if n := len(peer.Paths()); n != 2 {
		t.Fatalf("the peer recorded %d requests when Arrived(2) was closed, want 2", n)
	}
	if !closed(gate.Arrived(2)) {
		t.Fatal("Arrived(2), asked for after the second request arrived, is not closed")
	}
	if body, ok := answeredYet(first, then); ok {
		t.Fatalf("a request was answered %q before the gate opened", body)
	}
	gate.Open()
	if a, b := <-first, <-then; a != "held" || b != "held" {
		t.Fatalf("the requests were answered %q and %q, want both answered once the gate opened", a, b)
	}
}

func TestPeerWithNoAnswerReplies404(t *testing.T) {
	peer := harness.NewPeer(t)
	if r := get(
		t,
		peer.Target,
		peer.URLFor("/x"),
	); r.Status != http.StatusNotFound ||
		!strings.Contains(string(r.Body), "404") {
		t.Fatalf("/x = %d %q, want 404", r.Status, r.Body)
	}
}

func TestPeerRouteFuncSeesTheRequest(t *testing.T) {
	peer := harness.NewPeer(t)
	peer.RouteFunc("/echo", func(r harness.Request) harness.Answer {
		return harness.Bytes([]byte(r.Method + " " + r.RawQuery))
	})
	if r := get(t, peer.Target, peer.URLFor("/echo?a=1")); string(r.Body) != "GET a=1" {
		t.Fatalf("body = %q, want \"GET a=1\"", r.Body)
	}
	req := peer.Only(t)
	if v, ok := req.Header("User-Agent"); !ok || v == "" {
		t.Fatalf("the record holds no User-Agent: %v", req.Headers)
	}
}

func TestPeerRefusesAClientThatDoesNotTrustTheTestCA(t *testing.T) {
	peer := harness.NewPeer(t)
	// A client that trusts the system roots and not the run's test CA.
	err := try(t, harness.OwnClient(t, harness.Target{}), peer.URL)
	peer.Untrusted(t, err)
	if peer.Connections() == 0 {
		t.Fatal("the peer saw no connection: the refusal was not at the handshake")
	}
}

func TestClosedPeerRefusesTheDialAndTheCleanupStaysQuiet(t *testing.T) {
	peer := harness.NewPeer(t)
	if r := get(t, peer.Target, peer.URLFor("/before")); r.Status != http.StatusNotFound {
		t.Fatalf("the open peer answered %d, want 404", r.Status)
	}
	peer.Close()
	err := try(t, harness.OwnClient(t, peer.Target), peer.URLFor("/after"))
	if err == nil {
		t.Fatal("a closed peer answered a request")
	}
	var refused *net.OpError
	if !errors.As(err, &refused) || refused.Op != "dial" {
		t.Fatalf("err = %v, want a refused dial", err)
	}
	if got := strings.Join(peer.Paths(), " "); got != "/before" {
		t.Fatalf("paths = %q, want only /before", got)
	}
}

func TestBlockedCountsADialAndTheGuardOpensNone(t *testing.T) {
	blocked := harness.NewBlocked(t)
	err := try(t, resolvers.NewGuardedClientWithRootCAs(blocked.Trust), blocked.URL)
	stack.RequireGuardRefusal(t, err, blocked, "address_refused")
	// The positive control: a client with no guard does dial it, and it is counted.
	blocked.Dialled()
	get(t, blocked.Target, blocked.URL)
	if blocked.Connections() == 0 {
		t.Fatal("the blocked address counted no connection from a client that dialled it")
	}
}

func TestKeysAreOnePerNameAndTheSameEveryTime(t *testing.T) {
	a, again, b := harness.Key(t, "a"), harness.Key(t, "a"), harness.Key(t, "b")
	if !a.Public.Equal(again.Public) {
		t.Fatal("one name gave two keys")
	}
	if a.Public.Equal(b.Public) {
		t.Fatal("two names shared a key")
	}
	if !ed25519.Verify(a.Public, []byte("m"), ed25519.Sign(a.Private, []byte("m"))) {
		t.Fatal("the key does not sign for its own public half")
	}
}

func TestKeyFromSeedIsTheRFC8037Key(t *testing.T) {
	k := harness.KeyFromSeed(t, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	const publicHex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
	if got := hex.EncodeToString(k.Public); got != publicHex {
		t.Fatalf("public key = %s, want %s", got, publicHex)
	}
}

func TestClockStartsAtTheEpochAndMovesOnlyWhenAdvanced(t *testing.T) {
	clock := harness.NewClock(t)
	want := time.Date(2026, time.May, 1, 12, 0, 0, 0, time.UTC)
	if !clock.Now().Equal(want) {
		t.Fatalf("clock starts at %v, want %v", clock.Now(), want)
	}
	clock.Advance(time.Minute)
	if got := clock.Now(); !got.Equal(want.Add(time.Minute)) || clock.Unix() != got.Unix() {
		t.Fatalf("after one minute the clock reads %v", got)
	}
}

func TestOnlyFailsOnAnyOtherCountOfRequests(t *testing.T) {
	peer := harness.NewPeer(t)
	if msg := harness.FailureOf(t, func(tb testing.TB) { peer.Only(tb) }); !strings.Contains(msg, "0 requests") {
		t.Fatalf("Only on a peer that received nothing failed with %q, want it to name the count", msg)
	}
	get(t, peer.Target, peer.URLFor("/a"))
	if msg := harness.FailureOf(t, func(tb testing.TB) { peer.Only(tb) }); msg != "" {
		t.Fatalf("Only on a peer that received one request failed: %s", msg)
	}
	get(t, peer.Target, peer.URLFor("/b"))
	if msg := harness.FailureOf(t, func(tb testing.TB) { peer.Only(tb) }); !strings.Contains(msg, "2 requests") {
		t.Fatalf("Only on a peer that received two requests failed with %q, want it to name the count", msg)
	}
}

func TestReachedAndUntrustedFailWhenTheirClaimIsFalse(t *testing.T) {
	peer := harness.NewPeer(t)
	get(t, peer.Target, peer.URLFor("/seen"))
	if msg := harness.FailureOf(t, func(tb testing.TB) { peer.Reached(tb, "/seen", nil) }); msg != "" {
		t.Fatalf("Reached failed for a path the peer received: %s", msg)
	}
	if msg := harness.FailureOf(t, func(tb testing.TB) { peer.Reached(tb, "/unseen", nil) }); msg == "" {
		t.Fatal("Reached passed for a path the peer never received")
	}
	if msg := harness.FailureOf(t, func(tb testing.TB) { peer.Untrusted(tb, errors.New("other")) }); msg == "" {
		t.Fatal("Untrusted passed for an error that is no TLS verification failure")
	}
}

func TestBlockedFailsItsTestWhenItSawAConnectionUnlessTheTestSaidItDials(t *testing.T) {
	dial := func(b *harness.Blocked) {
		t.Helper()
		get(t, b.Target, b.URL)
	}
	unannounced := func(tb testing.TB) { dial(harness.NewBlocked(tb)) }
	if msg := harness.FailureOf(t, unannounced); !strings.Contains(msg, "1 connections") {
		t.Fatalf("a blocked address that saw a connection failed with %q, want it to count it", msg)
	}
	if msg := harness.FailureOf(t, func(tb testing.TB) {
		b := harness.NewBlocked(tb)
		b.Dialled()
		dial(b)
	}); msg != "" {
		t.Fatalf("a blocked address the test said it dials failed: %s", msg)
	}
	if msg := harness.FailureOf(t, func(tb testing.TB) { harness.NewBlocked(tb) }); msg != "" {
		t.Fatalf("a blocked address that saw nothing failed: %s", msg)
	}
}
