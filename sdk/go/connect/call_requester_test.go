package connect_test

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

// TestExecute_TakesARequesterPerCall: a purchase sends the requester the call names in
// place of the client's, with its delegation, and the acceptance covers it; the next
// call without one sends the client's again. A per-call requester with no id is refused
// before anything is sent.
func TestExecute_TakesARequesterPerCall(t *testing.T) {
	t.Parallel()
	client, offer, origin := servedVerifiedOffer(t)
	perCall := harness.Requester()
	perCall.Delegation = &forav1.Delegation{Presentation: "a.b.c"}
	if _, err := client.Execute(context.Background(), offer,
		foraconnect.WithCallRequester(perCall)); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	sent := origin.lastExecute()
	if sent == nil || !proto.Equal(sent.GetRequester(), perCall) {
		t.Fatalf("the Exchange received requester %v, want the call's %v", sent.GetRequester(), perCall)
	}
	if _, err := client.Execute(context.Background(), offer); err != nil {
		t.Fatalf("Execute without a per-call requester: %v", err)
	}
	if got := origin.lastExecute().GetRequester(); got.GetDelegation() != nil {
		t.Fatalf("the next call sent %v, want the client's requester", got)
	}
	unnamed := &forav1.Requester{Domain: harness.AgentHost}
	_, err := client.Execute(context.Background(), offer, foraconnect.WithCallRequester(unnamed))
	var call *foraconnect.CallError
	if !errors.As(err, &call) || call.Kind != foraconnect.CallMalformed {
		t.Fatalf("an unnamed per-call requester: %v, want a local refusal", err)
	}
}

// TestDiscover_TakesARequesterPerCall: a query that names no requester carries the one
// the call names, with its delegation, in place of the client's; the next query without
// one carries the client's again.
func TestDiscover_TakesARequesterPerCall(t *testing.T) {
	t.Parallel()
	client, _, origin := servedVerifiedOffer(t)
	perCall := harness.Requester()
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
	if got := origin.lastQuery().GetRequester(); got == nil || got.GetDelegation() != nil {
		t.Fatalf("the next query sent %v, want the client's requester", got)
	}
}

// TestBrokerResolve_TakesARequesterPerCall: a Broker discovery that names no requester
// carries the one the call names in place of the client's.
func TestBrokerResolve_TakesARequesterPerCall(t *testing.T) {
	t.Parallel()
	sig := newSigningFixture(t)
	stub := &stubBroker{}
	broker := brokerClient(serveBroker(t, sig, stub), sig)
	perCall := harness.Requester()
	perCall.Delegation = &forav1.Delegation{Presentation: "a.b.c"}
	if _, err := broker.Resolve(t.Context(), &forav1.DiscoveryRequest{Uris: []string{"https://publisher.test/a"}},
		foraconnect.WithCallRequester(perCall)); err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if got := stub.lastResolve().GetRequester(); !proto.Equal(got, perCall) {
		t.Fatalf("the Broker received requester %v, want the call's %v", got, perCall)
	}
}
