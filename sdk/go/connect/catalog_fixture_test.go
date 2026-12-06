package connect_test

// The Catalog services that record or constrain what a client sends them.

import (
	"context"
	"errors"
	"sync"

	connectrpc "connectrpc.com/connect"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraserver "github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// recordingCatalog answers every catalog RPC and records what reached it. Like a
// real Exchange it refuses a caller the verify seam did not prove.
type recordingCatalog struct {
	forav1connect.UnimplementedCatalogServiceHandler
	mu      sync.Mutex
	push    *forav1.PushResourcesRequest
	remove  *forav1.RemoveResourcesRequest
	refresh *forav1.RefreshCatalogRequest
	hits    int
	reject  *forav1.ErrorDetail // when set, PushResources fails with this typed detail
}

// admit refuses a caller the verify face did not admit, and otherwise counts the call and
// holds the origin's lock until the returned function runs.
func (c *recordingCatalog) admit(ctx context.Context) (func(), error) {
	if helpers.FromContext(ctx) == nil {
		return nil, connectrpc.NewError(connectrpc.CodeUnauthenticated, errors.New("origin: unverified caller"))
	}
	c.mu.Lock()
	c.hits++
	return c.mu.Unlock, nil
}

func (c *recordingCatalog) PushResources(
	ctx context.Context, req *connectrpc.Request[forav1.PushResourcesRequest],
) (*connectrpc.Response[forav1.PushResourcesResponse], error) {
	unlock, err := c.admit(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	c.push = req.Msg
	if c.reject != nil {
		cerr := connectrpc.NewError(connectrpc.CodeInvalidArgument, errors.New("push rejected"))
		return nil, foraserver.AttachDetail(cerr, c.reject)
	}
	return connectrpc.NewResponse(&forav1.PushResourcesResponse{
		Ver: helpers.ProtocolVersion, Accepted: int32(len(req.Msg.GetEntries())),
		Warnings: []string{"unregistered RESTRICTION_KIND_FUNCTION restriction token \"flib\" (term accepted)"},
	}), nil
}

func (c *recordingCatalog) RemoveResources(
	ctx context.Context, req *connectrpc.Request[forav1.RemoveResourcesRequest],
) (*connectrpc.Response[forav1.RemoveResourcesResponse], error) {
	unlock, err := c.admit(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	c.remove = req.Msg
	return connectrpc.NewResponse(&forav1.RemoveResourcesResponse{
		Ver: helpers.ProtocolVersion, Removed: int32(len(req.Msg.GetResources())),
	}), nil
}

func (c *recordingCatalog) RefreshCatalog(
	ctx context.Context, req *connectrpc.Request[forav1.RefreshCatalogRequest],
) (*connectrpc.Response[forav1.RefreshCatalogResponse], error) {
	unlock, err := c.admit(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	c.refresh = req.Msg
	return connectrpc.NewResponse(&forav1.RefreshCatalogResponse{Ver: helpers.ProtocolVersion, Started: true}), nil
}

func (c *recordingCatalog) hitCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits
}

// strictCatalog refuses a push carrying no entries with a typed catalog rejection,
// the refusal a malformed push earns at an Exchange.
type strictCatalog struct {
	forav1connect.UnimplementedCatalogServiceHandler
	hits int
}

func (c *strictCatalog) PushResources(
	ctx context.Context, req *connectrpc.Request[forav1.PushResourcesRequest],
) (*connectrpc.Response[forav1.PushResourcesResponse], error) {
	c.hits++
	if helpers.FromContext(ctx) == nil {
		return nil, connectrpc.NewError(connectrpc.CodeUnauthenticated, errors.New("origin: unverified caller"))
	}
	if len(req.Msg.GetEntries()) == 0 {
		return nil, foraserver.AttachDetail(
			connectrpc.NewError(connectrpc.CodeInvalidArgument, errors.New("no entries")),
			helpers.CatalogRejectionDetail("fora.v1.CatalogService", "a push carries at least one entry",
				forav1.CatalogRejectionReason_CATALOG_REJECTION_REASON_MALFORMED_ENTRY))
	}
	return connectrpc.NewResponse(&forav1.PushResourcesResponse{
		Ver: helpers.ProtocolVersion, Accepted: int32(len(req.Msg.GetEntries())),
	}), nil
}
