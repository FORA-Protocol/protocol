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
	requireRequesterPerCall(t, func(opts ...foraconnect.CallOption) error {
		_, err := client.Execute(context.Background(), offer, opts...)
		return err
	}, func() *forav1.Requester { return origin.lastExecute().GetRequester() },
		func(perCall *forav1.Requester) { requireAcceptancesName(t, origin.lastExecute(), perCall, agentKey) })
	next := origin.lastExecute()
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

// requireRequesterPerCall drives the per-call requester through one call: send with a
// requester of its own id and delegation, which sent must report as the one the peer
// received, then send without one, which sent must report as the client's requester.
// Each check of onSent runs on the per-call requester after the first send.
func requireRequesterPerCall(t *testing.T, send func(...foraconnect.CallOption) error,
	sent func() *forav1.Requester, onSent ...func(perCall *forav1.Requester),
) {
	t.Helper()
	perCall := harness.Requester()
	perCall.Id = "agent-per-call"
	perCall.Delegation = &forav1.Delegation{Presentation: "a.b.c"}
	if err := send(foraconnect.WithCallRequester(perCall)); err != nil {
		t.Fatalf("a call with a per-call requester: %v", err)
	}
	if got := sent(); !proto.Equal(got, perCall) {
		t.Fatalf("the peer received requester %v, want the call's %v", got, perCall)
	}
	for _, check := range onSent {
		check(perCall)
	}
	if err := send(); err != nil {
		t.Fatalf("a call without a per-call requester: %v", err)
	}
	if got := sent(); !proto.Equal(got, harness.Requester()) {
		t.Fatalf("the next call sent %v, want the client's requester", got)
	}
}

// TestDiscover_TakesARequesterPerCall: a query that names no requester carries the one
// the call names, with its own id and its delegation, in place of the client's; the next
// query without one carries the client's again.
func TestDiscover_TakesARequesterPerCall(t *testing.T) {
	t.Parallel()
	client, _, origin, _ := servedVerifiedOffer(t)
	query := stack.ValidQuery()
	query.Requester = nil
	requireRequesterPerCall(t, func(opts ...foraconnect.CallOption) error {
		_, err := client.Discover(t.Context(), query, opts...)
		return err
	}, func() *forav1.Requester { return origin.lastQuery().GetRequester() })
}

// TestBrokerResolve_TakesARequesterPerCall: a Broker discovery that names no requester
// carries the one the call names, with its own id, in place of the client's; the next
// discovery without one carries the client's again.
func TestBrokerResolve_TakesARequesterPerCall(t *testing.T) {
	t.Parallel()
	sig := newSigningFixture(t)
	stub := &stubBroker{}
	broker := brokerClient(serveBroker(t, sig, stub), sig)
	req := &forav1.DiscoveryRequest{Uris: []string{"https://publisher.test/a"}}
	requireRequesterPerCall(t, func(opts ...foraconnect.CallOption) error {
		_, err := broker.Resolve(t.Context(), req, opts...)
		return err
	}, func() *forav1.Requester { return stub.lastResolve().GetRequester() })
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
	requireRequesterPerCall(t, func(opts ...foraconnect.CallOption) error {
		_, err := broker.Execute(t.Context(), offers, opts...)
		return err
	}, func() *forav1.Requester { return origin.received().GetRequester() },
		func(perCall *forav1.Requester) { requireAcceptancesName(t, origin.received(), perCall, sig.pub) })
	elsewhere := harness.Requester()
	elsewhere.Domain = "someone-else.test"
	hits := origin.hits.Load()
	_, err := broker.Execute(t.Context(), offers, foraconnect.WithCallRequester(elsewhere))
	_ = stack.Refused(t, err, "requester_not_signer")
	if origin.hits.Load() != hits {
		t.Fatal("a purchase refused before it was sent reached the Broker")
	}
}
