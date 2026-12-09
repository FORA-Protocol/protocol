package connect_test

import (
	"context"
	"crypto/ed25519"
	"testing"

	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

// TestExecute_TakesARequesterPerCall: a purchase sends the requester the call names in
// place of the client's, with its delegation, and every acceptance the purchase carries
// verifies against that requester; the next call without one sends the client's again. A
// per-call requester with no id is refused as unnamed_requester before anything is
// sent.
func TestExecute_TakesARequesterPerCall(t *testing.T) {
	t.Parallel()
	client, offer, origin, agentKey := servedVerifiedOffer(t)
	perCall := harness.Requester()
	perCall.Id = "agent-per-call"
	perCall.Delegation = &forav1.Delegation{Presentation: "a.b.c"}
	if _, err := client.Execute(context.Background(), offer,
		foraconnect.WithCallRequester(perCall)); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	sent := origin.lastExecute()
	if sent == nil || !proto.Equal(sent.GetRequester(), perCall) {
		t.Fatalf("the Exchange received requester %v, want the call's %v", sent.GetRequester(), perCall)
	}
	requireAcceptancesName(t, sent, perCall, agentKey)
	if _, err := client.Execute(context.Background(), offer); err != nil {
		t.Fatalf("Execute without a per-call requester: %v", err)
	}
	next := origin.lastExecute()
	if !proto.Equal(next.GetRequester(), harness.Requester()) {
		t.Fatalf("the next call sent %v, want the client's requester", next.GetRequester())
	}
	unnamed := &forav1.Requester{Domain: harness.AgentHost}
	_, err := client.Execute(context.Background(), offer, foraconnect.WithCallRequester(unnamed))
	_ = stack.Refused(t, err, "unnamed_requester")
	if origin.lastExecute() != next {
		t.Fatal("a purchase refused before it was sent reached the Exchange")
	}
}

// requireAcceptancesName fails t unless every acceptance the sent request carries
// verifies, under key, against requester: each item's offer acceptance, and the
// request acceptance when there is one.
func requireAcceptancesName(t *testing.T, sent *forav1.TransactionRequest, requester *forav1.Requester,
	key ed25519.PublicKey,
) {
	t.Helper()
	if len(sent.GetItems()) == 0 {
		t.Fatal("the purchase carried no item")
	}
	for i, item := range sent.GetItems() {
		if err := helpers.VerifyOfferAcceptance(item.GetOffer(), requester, sent.GetIdempotencyKey(),
			item.GetAgentAcceptance().GetSignature(), key); err != nil {
			t.Fatalf("item %d: the acceptance does not cover requester %v: %v", i, requester, err)
		}
	}
	if acceptance := sent.GetAgentRequestAcceptance(); acceptance != nil {
		if _, err := helpers.VerifyRequestAcceptance(sent, acceptance, key); err != nil {
			t.Fatalf("the request acceptance does not cover requester %v: %v", requester, err)
		}
	}
}

// TestDiscover_TakesARequesterPerCall: a query that names no requester carries the one
// the call names, with its own id and its delegation, in place of the client's; the next
// query without one carries the client's again.
func TestDiscover_TakesARequesterPerCall(t *testing.T) {
	t.Parallel()
	client, _, origin, _ := servedVerifiedOffer(t)
	perCall := harness.Requester()
	perCall.Id = "agent-per-call"
	perCall.Delegation = &forav1.Delegation{Presentation: "a.b.c"}
	query := stack.ValidQuery()
	query.Requester = nil
	if _, err := client.Discover(t.Context(), query, foraconnect.WithCallRequester(perCall)); err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if got := origin.lastQuery().GetRequester(); !proto.Equal(got, perCall) {
		t.Fatalf("the Exchange received requester %v, want the call's %v", got, perCall)
	}
	if _, err := client.Discover(t.Context(), query); err != nil {
		t.Fatalf("Discover without a per-call requester: %v", err)
	}
	if got := origin.lastQuery().GetRequester(); !proto.Equal(got, harness.Requester()) {
		t.Fatalf("the next query sent %v, want the client's requester", got)
	}
}

// TestBrokerResolve_TakesARequesterPerCall: a Broker discovery that names no requester
// carries the one the call names, with its own id, in place of the client's; the next
// discovery without one carries the client's again.
func TestBrokerResolve_TakesARequesterPerCall(t *testing.T) {
	t.Parallel()
	sig := newSigningFixture(t)
	stub := &stubBroker{}
	broker := brokerClient(serveBroker(t, sig, stub), sig)
	perCall := harness.Requester()
	perCall.Id = "agent-per-call"
	perCall.Delegation = &forav1.Delegation{Presentation: "a.b.c"}
	req := &forav1.DiscoveryRequest{Uris: []string{"https://publisher.test/a"}}
	if _, err := broker.Resolve(t.Context(), req, foraconnect.WithCallRequester(perCall)); err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if got := stub.lastResolve().GetRequester(); !proto.Equal(got, perCall) {
		t.Fatalf("the Broker received requester %v, want the call's %v", got, perCall)
	}
	if _, err := broker.Resolve(t.Context(), req); err != nil {
		t.Fatalf("Resolve without a per-call requester: %v", err)
	}
	if got := stub.lastResolve().GetRequester(); !proto.Equal(got, harness.Requester()) {
		t.Fatalf("the next discovery sent %v, want the client's requester", got)
	}
}

// TestBrokerExecute_TakesARequesterPerCall: a Broker purchase sends the requester the
// call names in place of the client's, and every acceptance it carries verifies against
// that requester; the next purchase without one sends the client's again. A per-call
// requester whose domain is not the host of the directory the client signs as is
// refused as requester_not_signer before anything is sent.
func TestBrokerExecute_TakesARequesterPerCall(t *testing.T) {
	t.Parallel()
	sig := newSigningFixture(t)
	origin := &relayBroker{answer: &forav1.BrokerTransactionResponse{Ver: helpers.ProtocolVersion}}
	broker := brokerClient(serveBroker(t, sig, origin), sig)
	offers := []core.VerifiedOffer{signedOfferAt(t, "offer-a", "exchange-a.test", "USD")}
	perCall := harness.Requester()
	perCall.Id = "agent-per-call"
	perCall.Delegation = &forav1.Delegation{Presentation: "a.b.c"}
	if _, err := broker.Execute(t.Context(), offers, foraconnect.WithCallRequester(perCall)); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	sent := origin.received()
	if !proto.Equal(sent.GetRequester(), perCall) {
		t.Fatalf("the Broker received requester %v, want the call's %v", sent.GetRequester(), perCall)
	}
	requireAcceptancesName(t, sent, perCall, sig.pub)
	if _, err := broker.Execute(t.Context(), offers); err != nil {
		t.Fatalf("Execute without a per-call requester: %v", err)
	}
	if got := origin.received().GetRequester(); !proto.Equal(got, harness.Requester()) {
		t.Fatalf("the next purchase sent %v, want the client's requester", got)
	}
	elsewhere := harness.Requester()
	elsewhere.Domain = "someone-else.test"
	hits := origin.hits.Load()
	_, err := broker.Execute(t.Context(), offers, foraconnect.WithCallRequester(elsewhere))
	_ = stack.Refused(t, err, "requester_not_signer")
	if origin.hits.Load() != hits {
		t.Fatal("a purchase refused before it was sent reached the Broker")
	}
}
