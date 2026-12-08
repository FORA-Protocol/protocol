package connect_test

// Strict decoding of success answers, through the real client against a peer that
// answers what the option is meant to refuse. The error envelope's rules are in
// strict_envelope_test.go.

import (
	"context"
	"testing"

	connectrpc "connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protowire"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

// unknownCatalog answers a push with a field this SDK does not define.
type unknownCatalog struct {
	forav1connect.UnimplementedCatalogServiceHandler
}

func (unknownCatalog) PushResources(
	context.Context, *connectrpc.Request[forav1.PushResourcesRequest],
) (*connectrpc.Response[forav1.PushResourcesResponse], error) {
	resp := &forav1.PushResourcesResponse{Ver: helpers.ProtocolVersion, Accepted: 1}
	unknown := protowire.AppendTag(nil, 99, protowire.VarintType)
	resp.ProtoReflect().SetUnknown(protowire.AppendVarint(unknown, 7))
	return connectrpc.NewResponse(resp), nil
}

// Strict decoding refuses an answer that carries an unknown field, which the default
// decode keeps quietly. The default client accepting the same answer shows the field
// is the only thing refused.
func TestStrictDecoding_RefusesAnUnknownField(t *testing.T) {
	sig := newSigningFixture(t)
	srv := serveCatalog(t, sig, unknownCatalog{})

	lenient := catalogClientOf(srv, sig)
	if _, err := lenient.PushResources(context.Background(), stack.ValidPush()); err != nil {
		t.Fatalf("default decode refused the answer: %v", err)
	}

	strict := catalogClientOf(srv, sig, foraconnect.WithStrictDecoding())
	_, err := strict.PushResources(context.Background(), stack.ValidPush())
	wantCallError(t, err, foraconnect.CallMalformed)
	if cerr := callErrorFrom(t, err); cerr.Code != 0 {
		t.Errorf("code = %v; the peer answered OK and reached no error verdict", cerr.Code)
	}
}
