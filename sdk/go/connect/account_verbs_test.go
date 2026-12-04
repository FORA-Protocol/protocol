package connect_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	foraserver "github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

// GetAccountStatus
// ---------------------------------------------------------------------------

// An empty account handle is a NORMAL answer: this agent holds no account there
// yet. It is not a failure and must not be reported as one.
func TestGetAccountStatus_NoAccountIsANormalAnswer(t *testing.T) {
	sig := newSigningFixture(t)
	origin := &recordingAccount{}
	ex := selfAdvertisingExchange(t, sig, origin)

	client := sig.agentClient(ex.Peer)

	resp, err := client.GetAccountStatus(context.Background(),
		&forav1.GetAccountStatusRequest{Exchange: ex.Host})
	if err != nil {
		t.Fatalf("get account status: %v", err)
	}
	if resp.GetBillingRef() != "" || resp.GetActive() {
		t.Fatalf("response = %v, want an empty, inactive account", resp)
	}
	if got := origin.gotStatus.GetVer(); got != helpers.ProtocolVersion {
		t.Fatalf("ver = %q, want %q", got, helpers.ProtocolVersion)
	}
	if got := origin.gotStatus.GetExchange(); got != ex.Host {
		t.Fatalf("exchange = %q, want %q", got, ex.Host)
	}
}

// ---------------------------------------------------------------------------
// Both verbs
// ---------------------------------------------------------------------------

// The recipient is the caller's to set, and a request naming none — or naming
// something that is not a bare domain — is refused before anything is signed or
// sent. The shape rule is the contract's, which the routing tier's weaker
// dialability question is not a substitute for.
func TestAccountVerbs_RefuseAnUnaddressedRequest(t *testing.T) {
	sig := newSigningFixture(t)
	client := foraconnect.NewClient(
		"https://home.invalid",
		foraconnect.WithSigner(sig.signer),
		foraconnect.WithSignatureAgent(harness.AgentDirectory),
	)

	for _, exchange := range []string{"", "https://exchange.test", "exchange.test/path", "ex_change.test"} {
		name := exchange
		if name == "" {
			name = "no recipient at all"
		}
		t.Run(name, func(t *testing.T) {
			_, err := client.Register(context.Background(),
				&forav1.RegisterRequest{Exchange: exchange})
			assertNotSent(t, err)
			_, err = client.GetAccountStatus(context.Background(),
				&forav1.GetAccountStatusRequest{Exchange: exchange})
			assertNotSent(t, err)
		})
	}
}

// A nil request is a request that could not be assembled, not one the peer
// refused.
func TestAccountVerbs_RefuseANilRequest(t *testing.T) {
	client := foraconnect.NewClient("https://home.invalid")

	_, err := client.Register(context.Background(), nil)
	wantCallError(t, err, foraconnect.CallMalformed)
	_, err = client.GetAccountStatus(context.Background(), nil)
	wantCallError(t, err, foraconnect.CallMalformed)
}

// The caller's own protocol version wins: `ver` is filled only when empty.
func TestAccountVerbs_CallerVerWins(t *testing.T) {
	sig := newSigningFixture(t)
	origin := &recordingAccount{}
	ex := selfAdvertisingExchange(t, sig, origin)
	client := sig.agentClient(ex.Peer)

	if _, err := client.Register(context.Background(),
		&forav1.RegisterRequest{Ver: "9.9", Exchange: ex.Host}); err != nil {
		t.Fatalf("register: %v", err)
	}
	if got := origin.gotRegister.GetVer(); got != "9.9" {
		t.Fatalf("register ver = %q, want the caller's 9.9", got)
	}
	if _, err := client.GetAccountStatus(context.Background(),
		&forav1.GetAccountStatusRequest{Ver: "9.9", Exchange: ex.Host}); err != nil {
		t.Fatalf("get account status: %v", err)
	}
	if got := origin.gotStatus.GetVer(); got != "9.9" {
		t.Fatalf("status ver = %q, want the caller's 9.9", got)
	}
}

// A signed call is never redirected: following one would re-sign the caller's
// request for a target the peer chose.
func TestAccountVerbs_RefuseARedirect(t *testing.T) {
	sig := newSigningFixture(t)
	ex := stack.NewExchange(t, harness.Serving(http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) {
			http.Redirect(w, &http.Request{}, "http://elsewhere.invalid/", http.StatusFound)
		})))

	client := sig.agentClient(ex.Peer)

	_, err := client.GetAccountStatus(context.Background(),
		&forav1.GetAccountStatusRequest{Exchange: ex.Host})
	var cerr *foraconnect.CallError
	if !errors.As(err, &cerr) || cerr.Kind != foraconnect.CallUnreachable {
		t.Fatalf("err = %v, want CallUnreachable", err)
	}
}

// A status request carries no varying field, and signature timestamps have
// one-second resolution. Before the signing transport stamped a nonce, two calls
// inside one second signed IDENTICAL bytes and a peer screening replays on
// (key id, signature) refused the second. The fresh nonce per signature makes
// each call unique under either window.
//
// This is a behaviour test rather than a corpus row on purpose: it needs two
// sequential calls against a server holding a replay store.
func TestGetAccountStatus_IdenticalRequestsInOneSecondAreAccepted(t *testing.T) {
	// One reading, shared by both calls, so they land in the SAME second — which is
	// the condition under test. It has to be a real instant rather than a fixed
	// one, because the server verifies freshness against its own clock.
	now := harness.Wall()
	frozen := func() time.Time { return now }

	serve := func(t *testing.T, sig signingFixture, svc forav1connect.ExchangeServiceHandler) *stack.Exchange {
		t.Helper()
		path, h := foraserver.NewExchangeServiceHandler(svc,
			foraserver.WithKeyResolver(sig.resolver),
			foraserver.WithReplayStore(newMemReplayStore()))
		rpc := http.NewServeMux()
		rpc.Handle(path, h)
		return stack.NewExchange(t, harness.Serving(rpc))
	}

	call := func(t *testing.T, window core.Window) error {
		t.Helper()
		sig := newSigningFixture(t)
		ex := serve(t, sig, &recordingAccount{})
		client := sig.agentClient(ex.Peer, foraconnect.WithSignWindow(window))
		req := &forav1.GetAccountStatusRequest{Exchange: ex.Host}
		if _, err := client.GetAccountStatus(context.Background(), req); err != nil {
			t.Fatalf("first call: %v", err)
		}
		_, err := client.GetAccountStatus(context.Background(), req)
		return err
	}

	t.Run("a plain clock window", func(t *testing.T) {
		if err := call(t, core.ClockWindow(frozen, 5*time.Minute)); err != nil {
			t.Fatalf("the second identical call was refused under a clock window: %v", err)
		}
	})

	t.Run("a monotonic window", func(t *testing.T) {
		if err := call(t, core.MonotonicWindow(frozen, 5*time.Minute)); err != nil {
			t.Fatalf("the second call was refused under a monotonic window: %v", err)
		}
	})
}
