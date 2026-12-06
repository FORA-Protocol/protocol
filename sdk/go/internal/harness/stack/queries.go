package stack

import (
	"context"

	connectrpc "connectrpc.com/connect"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// ValidQuery is a discovery query that passes the proto rules, which every SDK client
// and server checks: it names the cast's Exchange and one URI, and carries the fixture
// agent as its requester.
func ValidQuery() *forav1.ResourceQuery {
	return ValidQueryFor("https://publisher.test/a")
}

// ValidQueryFor is ValidQuery asking about uris.
func ValidQueryFor(uris ...string) *forav1.ResourceQuery {
	return &forav1.ResourceQuery{Exchange: vectorio.ExchangeHost, Uris: uris, Requester: harness.Requester()}
}

// Discovery is the answer of an Exchange that offers offers: a response that names the
// cast's Exchange.
func Discovery(offers ...*forav1.Offer) *connectrpc.Response[forav1.ResourceResponse] {
	return connectrpc.NewResponse(&forav1.ResourceResponse{Exchange: vectorio.ExchangeHost, Offers: offers})
}

// InvalidatingInterceptor is an application interceptor that breaks the discovery query
// it is handed, by naming an Exchange that is not a domain, then passes it on. A client or
// handler that validates after its application interceptors refuses what it passes on.
func InvalidatingInterceptor() connectrpc.Interceptor {
	return connectrpc.UnaryInterceptorFunc(func(next connectrpc.UnaryFunc) connectrpc.UnaryFunc {
		return func(ctx context.Context, req connectrpc.AnyRequest) (connectrpc.AnyResponse, error) {
			if query, ok := req.Any().(*forav1.ResourceQuery); ok {
				query.Exchange = "not a domain"
			}
			return next(ctx, req)
		}
	})
}
