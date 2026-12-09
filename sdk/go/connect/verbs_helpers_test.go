package connect_test

import (
	"context"
	"sync"
	"testing"

	connectrpc "connectrpc.com/connect"
	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

// stubBroker serves one DiscoveryResponse, and records the last request it was sent.
type stubBroker struct {
	forav1connect.UnimplementedBrokerServiceHandler
	groups  []*forav1.OfferGroup
	absence *forav1.OfferAbsenceReason
	mu      sync.Mutex
	got     *forav1.DiscoveryRequest
}

// lastResolve returns the last request the Broker was sent.
func (b *stubBroker) lastResolve() *forav1.DiscoveryRequest {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.got
}

func (b *stubBroker) Resolve(
	_ context.Context, req *connectrpc.Request[forav1.DiscoveryRequest],
) (*connectrpc.Response[forav1.DiscoveryResponse], error) {
	b.mu.Lock()
	b.got = req.Msg
	b.mu.Unlock()
	return connectrpc.NewResponse(&forav1.DiscoveryResponse{
		Ver: helpers.ProtocolVersion, OfferGroups: b.groups, AbsenceReason: b.absence,
	}), nil
}

func absenceReason(r forav1.OfferAbsenceReason) *forav1.OfferAbsenceReason { return &r }

// crossHost serves a manifest advertising SOMEONE ELSE's origin — the case the
// same-host check exists to refuse.
//
// The advertised name is a foreign hostname rather than a second peer of the cast:
// anchoring compares hostnames, so a refusal must be driven by a genuinely different
// NAME, which is also the production shape.
func crossHost(t *testing.T) *stack.Exchange {
	t.Helper()
	ex := stack.NewExchange(t)
	ex.ManifestMembers(func() map[string]any { return map[string]any{"endpoint": "https://evil.invalid/v1"} })
	return ex
}
