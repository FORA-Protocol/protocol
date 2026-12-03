//go:build peernet

package connect_test

// The client options that reach the delivery fetch and the offer-derived leg, observed on
// a live peer on the peer network.

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/loopback"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/peernet"
)

// A supplied body cap is what the fetch enforces. Asserted through the refusal a
// too-large body produces, because the fetcher exposes no getter — deliberately,
// so a test cannot pass by reading back what it just set.
func TestPeerWithMaxContentBytes_BoundsTheFetchedBody(t *testing.T) {
	body := strings.Repeat("x", 512)
	content := peernet.Answering(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	})

	sig := newSigningFixture(t)
	client := peerClient(content, sig, foraconnect.WithMaxContentBytes(16))

	_, err := client.Fetch(context.Background(), content.URL+"/doc")
	wantCallError(t, err, foraconnect.CallTooLarge) // under a 16-byte cap

	// The same body under the default cap succeeds, so the refusal above is the
	// supplied bound rather than something else about the response.
	if _, err := peerClient(content, sig).Fetch(context.Background(), content.URL+"/doc"); err != nil {
		t.Fatalf("the same body under the default cap must succeed: %v", err)
	}
}

// A supplied fetch deadline is what bounds the call. The handler outlives it, so
// a client that ignored the option would block for the 30-second default and the
// test would time out rather than fail.
func TestPeerWithContentTimeout_BoundsTheFetch(t *testing.T) {
	release := make(chan struct{})
	content := peernet.Answering(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	defer close(release)

	client := peerClient(content, newSigningFixture(t), foraconnect.WithContentTimeout(50*time.Millisecond))

	start := time.Now()
	_, err := client.Fetch(context.Background(), content.URL+"/doc")
	if err == nil {
		t.Fatal("a fetch past its deadline must fail")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("fetch took %v; the supplied deadline was not applied", elapsed)
	}
}

// An idempotency key the caller put ON THE MESSAGE survives to the wire.
//
// The middle tier of the precedence rule, and the one with consequences: minting
// a default is intended, but overwriting a value the caller chose turns each of
// their retries into a fresh action, which is the double-counting the field
// exists to prevent. Fresh-mint and the per-call option are covered elsewhere;
// this is the branch a regression to "always mint" would slip past.
func TestPeerReportUsage_KeepsAKeyTheCallerPutOnTheMessage(t *testing.T) {
	sig := newSigningFixture(t)
	origin := &groupExchange{}
	peer, _ := exchangePeer(t, sig, origin)
	domain := peer.Host

	client := peerClient(peer, sig)

	const own = "app-owned-key-1"
	report := &forav1.UsageReport{
		Exchange:       domain,
		TransactionId:  "txn-1",
		IdempotencyKey: own,
	}
	if _, err := client.ReportUsage(context.Background(), report); err != nil {
		t.Fatalf("ReportUsage: %v", err)
	}
	if got := origin.gotReport.GetIdempotencyKey(); got != own {
		t.Errorf("idempotency key = %q, want the caller's own %q", got, own)
	}
}

// A supplied proof window reaches the delivery request's signature, so the
// freshness of a bound fetch is the caller's policy rather than the SDK's
// 30-second default.
func TestPeerWithProofWindow_ReachesTheFetchSignature(t *testing.T) {
	const created, expires = 1_700_000_000, 1_700_000_045

	content := peernet.Replying(t, loopback.Answer{Body: "bytes"})
	client := peerClient(content, newSigningFixture(t),
		foraconnect.WithProofWindow(func() (int64, int64) { return created, expires }))
	if _, err := client.Fetch(context.Background(), content.URL+"/doc"); err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	got := content.Received(t).Header.Get("Signature-Input")
	for _, want := range []string{"created=1700000000", "expires=1700000045"} {
		if !strings.Contains(got, want) {
			t.Errorf("proof Signature-Input = %q, want it to carry %s", got, want)
		}
	}
}

// Without the option the proof still carries a window, so it is a default rather
// than something a caller must supply to fetch at all.
func TestPeerProofWindow_DefaultsWhenUnset(t *testing.T) {
	content := peernet.Replying(t, loopback.Answer{Body: "bytes"})
	if _, err := peerClient(content, newSigningFixture(t)).Fetch(context.Background(), content.URL+"/doc"); err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	got := content.Received(t).Header.Get("Signature-Input")
	if !strings.Contains(got, "created=") || !strings.Contains(got, "expires=") {
		t.Errorf("proof Signature-Input = %q, want a stamped window from the default", got)
	}
}
