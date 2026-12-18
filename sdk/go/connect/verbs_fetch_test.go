package connect_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

func TestFetch_PresentsTheProofAndSurfacesATypedRefusal(t *testing.T) {
	sig := newSigningFixture(t)

	content := harness.NewPeer(t, harness.Named("publisher"))
	content.AnswerFunc(func(req harness.Request) harness.Answer {
		if strings.Contains(req.RawQuery, "refuse=1") {
			return harness.Bytes([]byte(`{"reason":"pop_expired"}`)).WithStatus(http.StatusForbidden)
		}
		return harness.Bytes([]byte("licensed bytes")).WithHeader("Content-Type", "text/plain")
	})

	client := sig.fetchClient(content)

	got, err := client.Fetch(context.Background(), content.URL+"/doc?agent_id=tp")
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if string(got.Body) != "licensed bytes" || got.MIMEType != "text/plain" {
		t.Errorf("content = %+v", got)
	}
	first := content.Only(t)
	_, keyed := first.Header(helpers.AgentKeyHeader)
	_, signed := first.Header("Signature")
	if !keyed || !signed {
		t.Error("the fetch presented no proof of possession")
	}

	// A refusal the edge names in its own vocabulary reaches the caller as the
	// SAME typed reason an RPC refusal would, through the same accessor.
	_, err = client.Fetch(context.Background(), content.URL+"/doc?refuse=1")
	assertExpiredProof(t, err)
}

// assertExpiredProof checks the typed detail of a fetch the edge refused pop_expired.
func assertExpiredProof(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected the edge refusal to surface")
	}
	detail, ok := foraconnect.ErrorDetailFrom(err)
	if !ok {
		t.Fatalf("no typed detail on a refused fetch: %v", err)
	}
	if got := detail.GetRetrievalAuthFailure().GetReason(); got !=
		forav1.RetrievalAuthFailureReason_RETRIEVAL_AUTH_FAILURE_REASON_PROOF_EXPIRED {
		t.Errorf("typed reason = %v, want PROOF_EXPIRED", got)
	}
	// The domain names the failing SURFACE, not the fetched URL: it is a grouping
	// key for tooling, and a per-URL value has unbounded cardinality and groups
	// nothing. Asserted as the exact value the cross-language error-detail corpus
	// uses, so a change here has to be a deliberate one.
	if got := detail.GetDomain(); got != "fora.v1.Edge" {
		t.Errorf("detail domain = %q, want the delivery edge as the failing surface", got)
	}
}

// A client that can buy but was never given the public half of its agent key
// cannot fetch, and says so rather than presenting a proof the edge will refuse.
func TestFetch_RefusesWithoutTheAgentPublicKey(t *testing.T) {
	sig := newSigningFixture(t)
	client := foraconnect.NewClient("https://home.invalid",
		foraconnect.WithSigner(sig.signer), foraconnect.WithSignatureAgent(harness.AgentDirectory))

	_, err := client.Fetch(context.Background(), "https://cdn.invalid/doc")
	wantCallError(t, err, foraconnect.CallNotSignable)
}

// A proof the agent's custody declines to sign is a proof that could not be produced:
// CallNotSignable. Only a refusal of the client's Signature-Agent makes a fetch a
// malformed call, so a client whose Signature-Agent is usable is not told to fix it.
func TestFetch_ACustodyFailureStaysNotSignable(t *testing.T) {
	sig := newSigningFixture(t)
	client := foraconnect.NewClient("https://home.invalid",
		foraconnect.WithSigner(decliningSigner{sig.signer}), foraconnect.WithAgentKey(sig.pub),
		foraconnect.WithSignatureAgent(harness.AgentDirectory))

	_, err := client.Fetch(context.Background(), "https://cdn.invalid/doc")
	wantCallError(t, err, foraconnect.CallNotSignable)
}

// decliningSigner is a signer whose custody declines every signature: its key id is
// the embedded signer's, and Sign always fails.
type decliningSigner struct{ helpers.Signer }

func (decliningSigner) Sign(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("custody declined to sign")
}

// ---------------------------------------------------------------------------
// Signature-Agent: the directory a peer resolves the caller's key from
// ---------------------------------------------------------------------------

// The configured directory must reach the WIRE, covered by the signature, as the
// signature's own Signature-Agent dictionary member. A peer resolves the caller's
// key in the directory that member names, so asserting the option sets a field
// would prove nothing: what matters is the bytes that leave.
func TestWithSignatureAgent_ReachesTheWireCovered(t *testing.T) {
	const dir = "https://agent.example"
	sig := newSigningFixture(t)

	srv := serveExchange(t, sig, &groupExchange{})

	client := foraconnect.NewClient(srv.URL, foraconnect.WithRootCAs(srv.Trust),
		foraconnect.WithSigner(sig.signer), foraconnect.WithSignatureAgent(dir),
		foraconnect.WithRequester(harness.Requester()))

	// The call must SUCCEED: the header participates in the signature, so a value
	// that reached the wire without being covered correctly would fail here.
	if _, err := client.Discover(context.Background(), &forav1.ResourceQuery{
		Exchange: vectorio.ExchangeHost, Uris: []string{"https://site.test/a"}, Ver: helpers.ProtocolVersion,
	}); err != nil {
		t.Fatalf("Discover: %v", err)
	}
	req := srv.Only(t)
	gotAgent, _ := req.Header("Signature-Agent")
	gotSigInput, _ := req.Header("Signature-Input")
	if want := `sig1="` + resolvers.WBADirectoryURL("https", "agent.example") + `"`; gotAgent != want {
		t.Errorf("Signature-Agent = %q, want %q", gotAgent, want)
	}
	// Present is not enough — an uncovered header is one any intermediary may
	// rewrite, which is the whole reason the component is in the required set.
	if !strings.Contains(gotSigInput, `"signature-agent";key="sig1"`) {
		t.Errorf("Signature-Input = %q; want it to cover its Signature-Agent member", gotSigInput)
	}
}

// The Broker face stamps it too. Both clients reach the wire through the same
// plumbing, and that is the property worth pinning rather than assuming — a
// second construction path is exactly where one knob gets dropped.
func TestWithSignatureAgent_BrokerClientStampsItToo(t *testing.T) {
	const dir = "https://agent.example"
	sig := newSigningFixture(t)

	srv := serveBroker(t, sig, &stubBroker{})

	broker := brokerClient(srv, sig, foraconnect.WithSignatureAgent(dir))
	if _, err := broker.Resolve(context.Background(),
		&forav1.DiscoveryRequest{Ver: helpers.ProtocolVersion}); err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	gotAgent, _ := srv.Only(t).Header("Signature-Agent")
	if want := `sig1="` + resolvers.WBADirectoryURL("https", "agent.example") + `"`; gotAgent != want {
		t.Errorf("Signature-Agent = %q, want %q", gotAgent, want)
	}
}

// WithRequestIDFunc reaches the DELIVERY leg, not only the RPC legs.
//
// The two RPC legs correlate through an interceptor; a delivery fetch is a plain
// GET that never reaches one, so the option had to be threaded to the fetcher
// separately. A caller that passes one mint reasonably expects one id across every
// leg of a call, and a delivery edge that mints its own when the header is absent
// is where the gap surfaces — as two log lines under two ids and nothing joining
// them.
func TestFetch_CarriesTheClientsCorrelationID(t *testing.T) {
	sig := newSigningFixture(t)

	content := harness.NewPeer(t, harness.Named("publisher"))
	content.Answer(harness.Bytes([]byte("licensed bytes")).WithHeader("Content-Type", "text/plain"))

	client := sig.fetchClient(content,
		foraconnect.WithRequestIDFunc(func() string { return "req-from-the-caller" }))

	got := fetchedRequestID(t, client, content)
	if got != "req-from-the-caller" {
		t.Errorf("%s = %q, want the client's own mint", helpers.RequestIDHeader, got)
	}
}

// And with no mint configured the leg still correlates: the client falls back to
// the same default source the RPC legs use, so the id is present rather than left
// for the edge to invent.
func TestFetch_CorrelatesEvenWithNoMintConfigured(t *testing.T) {
	sig := newSigningFixture(t)

	content := harness.NewPeer(t, harness.Named("publisher"))
	content.Answer(harness.Bytes([]byte("bytes")))

	client := sig.fetchClient(content)

	got := fetchedRequestID(t, client, content)
	if got == "" {
		t.Errorf("%s is empty; the client must fall back to the default mint", helpers.RequestIDHeader)
	}
}
