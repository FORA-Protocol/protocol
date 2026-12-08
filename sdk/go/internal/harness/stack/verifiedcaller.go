package stack

import (
	"context"
	"errors"

	connectrpc "connectrpc.com/connect"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// RequireVerified is the auth guard of an origin handler a test serves behind the SDK's
// server face, as a platform handler has it: it returns the verified request the face put
// in ctx, or a CodeUnauthenticated error when there is none, so the handler refuses
// before any side effect.
func RequireVerified(ctx context.Context) (*helpers.VerifiedRequest, error) {
	verified := helpers.FromContext(ctx)
	if verified == nil {
		return nil, connectrpc.NewError(connectrpc.CodeUnauthenticated, errors.New("origin: unverified caller"))
	}
	return verified, nil
}
