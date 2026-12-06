package connect_test

// Coverage for the bidirectional protovalidate interceptor every client wires. No option
// turns it off: a request that violates the proto rules is refused locally, before the
// round trip and before it is signed, as CallMalformed, and so is an answer that does.
// An application interceptor cannot put an invalid message on the wire either: validation
// sits innermost, below the interceptors WithInterceptors adds.

import (
	"context"
	"errors"
	"testing"

	connectrpc "connectrpc.com/connect"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// TestClient_RefusesAnInvalidRequestBeforeSending pins that the client's validate
// interceptor rejects a request whose reflected offer violates the proto rules (an offer
// with no pricing.model — not_in [0]) with CodeInvalidArgument, reported as CallMalformed,
// before the round trip: the Exchange is never asked.
func TestClient_RefusesAnInvalidRequestBeforeSending(t *testing.T) {
	t.Parallel()
	sig := newSigningFixture(t)
	off := newOfferFixture(t)
	srv := serveExchange(t, sig, &recordingExecute{})
	verified := verifyStrict(t, signOffer(t, off.exchangeKey, modelessOffer()), off.exchangePub)

	_, err := sig.agentClient(srv).Execute(context.Background(), verified)
	if err == nil {
		t.Fatal("validation must reject an offer with no pricing.model")
	}
	wantCallError(t, err, foraconnect.CallMalformed)
	if got := connectrpc.CodeOf(err); got != connectrpc.CodeInvalidArgument {
		t.Fatalf("want CodeInvalidArgument, got %v (err=%v)", got, err)
	}
	if n := len(srv.Requests()); n != 0 {
		t.Fatalf("the Exchange received %d requests, want none", n)
	}
}

// TestWithInterceptors_CannotPutAnInvalidRequestOnTheWire pins the order of the stack:
// an application interceptor that breaks the request it was handed is refused by the
// validate interceptor below it, so the invalid message is never signed or sent.
func TestWithInterceptors_CannotPutAnInvalidRequestOnTheWire(t *testing.T) {
	t.Parallel()
	sig := newSigningFixture(t)
	srv := serveExchange(t, sig, &recordingExecute{})
	breaking := connectrpc.UnaryInterceptorFunc(func(next connectrpc.UnaryFunc) connectrpc.UnaryFunc {
		return func(ctx context.Context, req connectrpc.AnyRequest) (connectrpc.AnyResponse, error) {
			if query, ok := req.Any().(*forav1.ResourceQuery); ok {
				query.Exchange = "not a domain"
			}
			return next(ctx, req)
		}
	})
	client := sig.agentClient(srv, foraconnect.WithInterceptors(breaking))

	_, err := client.Discover(context.Background(), &forav1.ResourceQuery{
		Exchange: vectorio.ExchangeHost, Uris: []string{"https://publisher.test/a"},
	})
	wantCallError(t, err, foraconnect.CallMalformed)
	if n := len(srv.Requests()); n != 0 {
		t.Fatalf("the Exchange received %d requests, want none", n)
	}
	var cerr *connectrpc.Error
	if !errors.As(err, &cerr) || cerr.Code() != connectrpc.CodeInvalidArgument {
		t.Fatalf("want a CodeInvalidArgument cause, got %v", err)
	}
}

// TestClient_RefusesAnInvalidAnswer pins that the answer is validated too: a response
// that violates the proto rules is refused as CallMalformed, not handed back.
func TestClient_RefusesAnInvalidAnswer(t *testing.T) {
	t.Parallel()
	sig := newSigningFixture(t)
	srv := serveExchange(t, sig, &groupExchange{groups: []*forav1.OfferGroup{{Uri: "not a uri"}}})

	_, err := sig.agentClient(srv).Discover(context.Background(), &forav1.ResourceQuery{
		Exchange: vectorio.ExchangeHost, Uris: []string{"https://publisher.test/a"},
	})
	wantCallError(t, err, foraconnect.CallMalformed)
}
