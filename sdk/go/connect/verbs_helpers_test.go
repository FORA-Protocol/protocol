package connect_test

import (
	"context"
	"testing"

	connectrpc "connectrpc.com/connect"
	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

// stubBroker serves one DiscoveryResponse.
type stubBroker struct {
	forav1connect.UnimplementedBrokerServiceHandler
	groups  []*forav1.OfferGroup
	absence *forav1.OfferAbsenceReason
}

func (b *stubBroker) Resolve(
	_ context.Context, _ *connectrpc.Request[forav1.DiscoveryRequest],
) (*connectrpc.Response[forav1.DiscoveryResponse], error) {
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
