//go:build peernet

package connect_test

// The failure classes of the offer-derived leg and the delivery fetch, against live peers
// on the peer network.

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"

	connectrpc "connectrpc.com/connect"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	foraserver "github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/peernet"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// A transient failure to reach the manifest is UNREACHABLE, not a refusal to
// send. The distinction is the whole point of the classification: a caller
// following the documented handling for a refusal would drop a usage report for
// good over a momentary outage.
func TestPeerReportUsage_TransientResolveFailureIsUnreachable(t *testing.T) {
	// A closed port of the peer's own address, which the guard passes: the manifest
	// fetch fails at the transport, which is exactly the shape of a DNS blip or a
	// restarting Exchange. Nothing in the peer's container listens on port 1.
	peer := peernet.Serve(t, peernet.NotFound)

	cerr := callErrorFrom(t, reportUsageAt(context.Background(), t, peer, net.JoinHostPort(peer.Name, "1")))
	if cerr.Kind != foraconnect.CallUnreachable {
		t.Errorf("kind = %v, want CallUnreachable — a transport failure is retryable, "+
			"and reporting it as a refusal tells a caller to give up", cerr.Kind)
	}
}

// reportToManifest sends a usage report to an Exchange whose manifest is manifest,
// and returns the CallError the report must end in.
func reportToManifest(t *testing.T, manifest string) (*foraconnect.CallError, error) {
	t.Helper()
	peer := peernet.Answering(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(manifest))
	})
	err := reportUsageAt(context.Background(), t, peer, peer.Host)
	return callErrorFrom(t, err), err
}

// An Exchange that answers the manifest but advertises no endpoint is a VERDICT,
// not a transport failure: it was reached, and it has nothing to offer. The
// opposite branch of the same classification.
func TestPeerReportUsage_NoAdvertisedEndpointIsNotSent(t *testing.T) {
	cerr, err := reportToManifest(t, `{"ver":"`+helpers.WellKnownManifestVersion+`"}`) // no endpoint
	if cerr.Kind != foraconnect.CallNotSent {
		t.Errorf("kind = %v, want CallNotSent — the Exchange answered and advertises nothing", cerr.Kind)
	}
	if !errors.Is(err, resolvers.ErrNoEndpoint) {
		t.Error("the resolver's sentinel must stay reachable through the classification")
	}
}

// An Exchange whose manifest carries a document version this reader does not
// accept is a VERDICT too: the manifest was fetched and parsed, and the reader
// refuses to act on it. Nothing about a retry changes the version served.
func TestPeerReportUsage_UnacceptedManifestVersionIsNotSent(t *testing.T) {
	cerr, err := reportToManifest(t, `{"ver":"2.0","endpoint":"https://exchange.invalid"}`)
	if cerr.Kind != foraconnect.CallNotSent {
		t.Errorf("kind = %v, want CallNotSent — the manifest was read and its version refused", cerr.Kind)
	}
	if !errors.Is(err, resolvers.ErrManifestVersionRefused) {
		t.Error("the resolver's version sentinel must stay reachable through the classification")
	}
}

// A peer that refuses because the response exceeds the read cap surfaces as
// CallTooLarge rather than as a generic refusal, so a caller can tell "raise your
// budget" from "the Exchange said no".
func TestPeerSendError_ResourceExhaustedIsTooLarge(t *testing.T) {
	peer, _ := manifestPeer(t, refusalHandler(http.StatusTooManyRequests, "application/json",
		`{"code":"resource_exhausted","message":"too big"}`))

	err := reportUsageAt(context.Background(), t, peer, peer.Host)
	if cerr := callErrorFrom(t, err); cerr.Kind != foraconnect.CallTooLarge {
		t.Errorf("kind = %v, want CallTooLarge for a resource-exhausted peer", cerr.Kind)
	}
	// The Connect error stays reachable underneath, so a caller that wants the
	// code rather than the SDK's class can still get it.
	var connErr *connectrpc.Error
	if !errors.As(err, &connErr) {
		t.Error("the Connect error must stay reachable through the wrapper")
	}
}

// A caller that cancels its own context has not been refused by anyone.
// connect-go stamps CodeCanceled on a locally cancelled call, and reporting that
// as CallRefused would tell the caller the Exchange declined a request the
// Exchange may never have finished reading — a final verdict, invented locally,
// about a peer that said nothing.
func TestPeerSendError_CallerCancellationIsNotARefusal(t *testing.T) {
	release, reached := make(chan struct{}), make(chan struct{})
	var once sync.Once
	peer, _ := manifestPeer(t, http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		once.Do(func() { close(reached) })
		<-release
	}))
	// Registered AFTER the server's own cleanup so it runs BEFORE it: Close blocks
	// on the in-flight handler, which is parked on release until this fires.
	t.Cleanup(func() { close(release) })

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-reached // the RPC is on the wire; nothing has answered it
		cancel()
	}()

	cerr := callErrorFrom(t, reportUsageAt(ctx, t, peer, peer.Host))
	if cerr.Kind != foraconnect.CallUnreachable {
		t.Errorf("kind = %v, want CallUnreachable — the caller gave up; the peer did not refuse", cerr.Kind)
	}
}

// The peer's own sentence reaches a caller as a VALUE, not as something to parse
// back out of a rendered error.
//
// It is filled from a typed detail the PEER emitted, and from nothing else. Two
// other things look like candidates and are not: the transport envelope's prose,
// which a transport synthesizes and so is a property of the language rather than
// of the answer, and a detail this SDK built ITSELF on the content leg, whose
// message is our sentence with the edge's token quoted into it. The field exists
// so a consumer can attribute words to a remote party; a field that sometimes
// holds our own words cannot do that job at all.
func TestPeerCallError_CarriesThePeersSentence(t *testing.T) {
	t.Run("a typed detail's message wins", func(t *testing.T) {
		sig := newSigningFixture(t)
		detail := foraserver.NewErrorDetail(
			"fora.v1.ExchangeService", "the account is not active", nil)
		refusal := foraserver.AttachDetail(connectrpc.NewError(
			connectrpc.CodeFailedPrecondition, errors.New("envelope prose")), detail)
		peer, _ := exchangePeer(t, sig, &recordingAccount{refuse: refusal})
		domain := peer.Host

		client := signingClient(peer, sig)
		_, err := client.GetAccountStatus(context.Background(),
			&forav1.GetAccountStatusRequest{Exchange: domain})

		assertPeerMessage(t, err, "the account is not active")
	})

	// An answer that did not come from a FORA service carries no message of its
	// own. The text a transport synthesizes for one is that transport's — connect-go
	// writes a status line where a fetch-based client writes nothing — so carrying
	// it would make the field's value a property of the language. It stays
	// reachable through the cause, where it reads as what it is.
	t.Run("no typed detail leaves it empty", func(t *testing.T) {
		sig := newSigningFixture(t)
		peer, _ := manifestPeer(t, http.HandlerFunc(
			func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"code":"unavailable","message":"draining"}`))
			}))

		client := signingClient(peer, sig)
		_, err := client.GetAccountStatus(context.Background(),
			&forav1.GetAccountStatusRequest{Exchange: peer.Host})

		assertPeerMessage(t, err, "")
		// The transport's own account is not lost, only kept out of the field that
		// claims to hold the peer's words.
		if !strings.Contains(err.Error(), "draining") {
			t.Fatalf("the transport's text is gone entirely: %v", err)
		}
	})

	// The content leg builds a typed detail LOCALLY, out of the edge's refusal
	// token: the token is the edge's, the sentence around it is this SDK's. So a
	// detail is present and the peer's message is still empty — which is the case
	// that separates "fill it from the detail" from "fill it where the peer's own
	// answer was decoded", and the only one where the two differ.
	t.Run("a detail this SDK synthesized leaves it empty", func(t *testing.T) {
		sig := newSigningFixture(t)
		edge := peernet.Answering(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"reason":"pop_expired"}`))
		})

		client := fetchClient(edge, sig)
		_, err := client.Fetch(context.Background(), edge.URL+"/doc?agent_id=tp")

		// The typed reason still reaches the caller — this is not about losing it.
		if _, ok := foraconnect.ErrorDetailFrom(err); !ok {
			t.Fatalf("no typed detail on a refused fetch: %v", err)
		}
		assertPeerMessage(t, err, "")
	})

	// The registration pre-check is the same rule with no peer involved at all: the
	// request never left the process, so there is no remote party whose words this
	// field could hold. A detail is present because the schema failures are worth
	// carrying; the sentence around them is ours.
	t.Run("a detail the registration pre-check synthesized leaves it empty", func(t *testing.T) {
		cerr, _ := refusedByTheSchema(t, legalEntitySchema, map[string]any{"trading_name": "Acme"})

		if _, ok := foraconnect.ErrorDetailFrom(cerr); !ok {
			t.Fatalf("no typed detail on a refused registration: %v", cerr)
		}
		assertPeerMessage(t, cerr, "")
	})
}

func assertPeerMessage(t *testing.T, err error, want string) {
	t.Helper()
	var cerr *foraconnect.CallError
	if !errors.As(err, &cerr) {
		t.Fatalf("not a typed failure: %v", err)
	}
	if cerr.PeerMessage != want {
		t.Fatalf("peer message = %q, want %q", cerr.PeerMessage, want)
	}
	// The token stays a token: prose never leaks into the field a caller branches
	// on, which is the mistake this SDK has already made once and reverted.
	if strings.Contains(cerr.Reason, " ") {
		t.Fatalf("reason %q is prose, not a machine token", cerr.Reason)
	}
}
