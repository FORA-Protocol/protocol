package connect

import (
	"context"

	connectrpc "connectrpc.com/connect"
	validate "connectrpc.com/validate"

	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// requestIDMint resolves the correlation-id source once, so every leg of a client
// reads the same one.
//
// It is a named function rather than a nil check at each site because the legs do
// not share a mechanism: the RPC legs correlate through the interceptor below, and
// the delivery fetch is a plain GET that never reaches an interceptor and takes its
// own hook. Two nil checks are two places for the default to drift, and the leg
// that would drift silently is the one carrying no id at all.
func requestIDMint(mint core.RequestIDFunc) core.RequestIDFunc {
	if mint == nil {
		return core.DefaultRequestID
	}
	return mint
}

// newRequestIDInterceptor is a true connect.Interceptor (header-level, so it does not
// need the marshaled body): on an outbound unary call it stamps X-Request-ID when
// absent so downstream logs correlate. It is the client face's counterpart of the
// server face's http-seam request-id wrapper (core.RequestIDMiddleware), which mints
// an id through a core.RequestIDFunc when a request arrives without one.
func newRequestIDInterceptor(mint core.RequestIDFunc) connectrpc.Interceptor {
	mint = requestIDMint(mint)
	return connectrpc.UnaryInterceptorFunc(func(next connectrpc.UnaryFunc) connectrpc.UnaryFunc {
		return func(ctx context.Context, req connectrpc.AnyRequest) (connectrpc.AnyResponse, error) {
			if req.Spec().IsClient && req.Header().Get(core.RequestIDHeader) == "" {
				req.Header().Set(core.RequestIDHeader, mint())
			}
			return next(ctx, req)
		}
	})
}

// NewValidateInterceptor returns the bidirectional protovalidate interceptor built
// on the vetted connectrpc.com/validate library. It validates requests, responses,
// AND error details (WithValidateResponses) — the two-way SDK-validated contract of
// reference-implementation ADR-019 — reusing the shared protovalidate engine
// helpers.Validate wraps so the interceptor and the L1 pre-check share one engine
// (zero rule drift). Both faces always wire it. It is the SINGLE definition both the client (this package) and
// the server binding (sdk/go/connectserver, which imports it) compose, so the two
// faces share one validate interceptor with zero duplication.
func NewValidateInterceptor() (connectrpc.Interceptor, error) {
	v, err := helpers.SharedValidator()
	if err != nil {
		return nil, err
	}
	return validate.NewInterceptor(
		validate.WithValidator(v),
		validate.WithValidateResponses(),
	), nil
}

// invalidMessageError marks a failure of the client's own validation: a request it
// refused to send, or an answer it refused to hand back.
type invalidMessageError struct{ err error }

func (e *invalidMessageError) Error() string { return e.err.Error() }
func (e *invalidMessageError) Unwrap() error { return e.err }

// localValidation wraps the validate interceptor so a client reports its own
// refusal as CallMalformed. connect-go gives that refusal a Connect code, which
// would otherwise read as the peer's verdict on a call the peer never judged. An
// error the next layer returned passes through as it is.
func localValidation(v connectrpc.Interceptor) connectrpc.Interceptor {
	return connectrpc.UnaryInterceptorFunc(func(next connectrpc.UnaryFunc) connectrpc.UnaryFunc {
		return func(ctx context.Context, req connectrpc.AnyRequest) (connectrpc.AnyResponse, error) {
			var below error
			resp, err := v.WrapUnary(func(ctx context.Context, req connectrpc.AnyRequest) (connectrpc.AnyResponse, error) {
				resp, err := next(ctx, req)
				below = err
				return resp, err
			})(ctx, req)
			if err != nil && below == nil {
				return nil, &invalidMessageError{err: err}
			}
			return resp, err
		}
	})
}
