package harness_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

// TestPort443PeersShareOneListenerByName: a peer on port 443 has an origin with no
// port, answers its own routes, and counts its handshakes; two names on port 443 at once
// each get their own requests. None of these tests calls t.Parallel, as the option
// requires.
func TestPort443PeersShareOneListenerByName(t *testing.T) {
	a := harness.AnsweringPeer(t, harness.Bytes([]byte("a")), harness.OnPort443())
	b := harness.AnsweringPeer(t, harness.Bytes([]byte("b")), harness.Named("exchange"), harness.OnPort443())
	if a.URL != "https://peer.fora.test" || a.Host != "peer.fora.test" {
		t.Fatalf("URL %q, Host %q; want the origin with no port", a.URL, a.Host)
	}
	if r := get(t, a.Target, a.URLFor("/x")); string(r.Body) != "a" {
		t.Fatalf("peer answered %q, want a", r.Body)
	}
	if r := get(t, b.Target, b.URLFor("/y")); string(r.Body) != "b" {
		t.Fatalf("exchange answered %q, want b", r.Body)
	}
	if got := strings.Join(a.Paths(), " ") + "|" + strings.Join(b.Paths(), " "); got != "/x|/y" {
		t.Fatalf("paths = %q, want each name's own request", got)
	}
	if a.Handshakes() == 0 || a.Connections() == 0 {
		t.Fatalf("handshakes %d, connections %d, want both counted", a.Handshakes(), a.Connections())
	}
}

// TestPort443NameServesOnceAndAClosedPeerAnswers421: a second peer of a name already on
// port 443 fails the test that asks for it, and a closed peer's name answers 421 until
// it is taken again.
func TestPort443NameServesOnceAndAClosedPeerAnswers421(t *testing.T) {
	first := harness.NewPeer(t, harness.Named("broker"), harness.OnPort443())
	msg := harness.FailureOf(t, func(tb testing.TB) { harness.NewPeer(tb, harness.Named("broker"), harness.OnPort443()) })
	if !strings.Contains(msg, "already serves on port 443") {
		t.Fatalf("a second broker on port 443: %q, want the test failed", msg)
	}
	first.Close()
	if r := get(t, first.Target, first.URLFor("/after")); r.Status != http.StatusMisdirectedRequest {
		t.Fatalf("the closed peer's name answered %d, want 421", r.Status)
	}
	again := harness.AnsweringPeer(t, harness.Bytes([]byte("again")), harness.Named("broker"), harness.OnPort443())
	if r := get(t, again.Target, again.URLFor("/")); string(r.Body) != "again" {
		t.Fatalf("the name taken again answered %q", r.Body)
	}
}
