package connect

// How a verb sends. Every verb has the same two paths: raw mode sends the caller's
// bytes as they are, and otherwise the client refuses a nil message, prepares its own
// copy and sends that. Each path is written here once, for the verbs that go to a
// configured address and for the verbs that route to the Exchange the message names.

import (
	"context"
	"errors"

	connectrpc "connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
)

// message is the pointer form of a generated message struct.
type message[T any] interface {
	*T
	proto.Message
}

// routable is a message that names the Exchange it is for.
type routable[T any] interface {
	message[T]
	GetExchange() string
}

// sendFunc is a generated unary client method.
type sendFunc[Req, Res any] func(context.Context, *connectrpc.Request[Req]) (*connectrpc.Response[Res], error)

// verb is what a client call is named, where its raw bytes go and how its message is
// prepared: prepare stamps the client's own copy and refuses what is not sent.
type verb[Req any] struct {
	// op names the call in a CallError; noun names the message in the nil refusal.
	op, noun  string
	procedure string
	prepare   func(*Req) error
}

// newVerb is a verb whose message is a request.
func newVerb[Req any](op, procedure string, prepare func(*Req) error) verb[Req] {
	return verb[Req]{op: op, noun: "request", procedure: procedure, prepare: prepare}
}

// ownCopy refuses a nil message, then returns the copy of it the client prepares and
// sends, so the message the caller built stays untouched. A refusal of prepare that
// is not already a CallError is a message that could not be built: CallMalformed.
func ownCopy[Req any, P message[Req]](v verb[Req], msg P) (P, error) {
	if msg == nil {
		return nil, malformed(v.op, errors.New(v.noun+" is nil"))
	}
	sent := proto.CloneOf(msg)
	if err := v.prepare(sent); err != nil {
		if failed, ok := asCallError(err); ok {
			return nil, failed
		}
		return nil, malformed(v.op, err)
	}
	return sent, nil
}

// answered sends msg and returns the answer, classifying a failure.
func answered[Req, Res any](ctx context.Context, op string, send sendFunc[Req, Res], msg *Req) (*Res, error) {
	resp, err := send(ctx, connectrpc.NewRequest(msg))
	if err != nil {
		return nil, sendError(op, err)
	}
	return resp.Msg, nil
}

// configuredCall is a unary call of a verb whose address is configured.
type configuredCall[Req, Res any] struct {
	verb[Req]
	to   rawTarget
	send sendFunc[Req, Res]
}

// sendConfigured runs call for msg: the raw body when the options carry one,
// otherwise the client's prepared copy of msg.
func sendConfigured[Req, Res any, P message[Req]](
	ctx context.Context, call configuredCall[Req, Res], msg P, opts []CallOption,
) (*Res, error) {
	if cc := resolveCall(opts); cc.rawSet {
		return rawCall[Res](ctx, call.to, call.op, call.procedure, cc.rawBody)
	}
	sent, err := ownCopy(call.verb, msg)
	if err != nil {
		return nil, err
	}
	return answered(ctx, call.op, call.send, (*Req)(sent))
}

// routedCall is a unary call to the Exchange the message names, which the pool holds
// one client for. send is the generated method, unbound.
type routedCall[Req, Res any] struct {
	verb[Req]
	send func(
		forav1connect.ExchangeServiceClient, context.Context, *connectrpc.Request[Req],
	) (*connectrpc.Response[Res], error)
}

// sendRouted runs call for msg. Raw mode routes on the exchange the body names;
// otherwise the destination is the one the prepared copy names.
func sendRouted[Req, Res any, P routable[Req]](
	ctx context.Context, c *Client, call routedCall[Req, Res], msg P, opts []CallOption,
) (*Res, error) {
	if cc := resolveCall(opts); cc.rawSet {
		exchange, err := rawExchange(call.op, cc.rawBody, P(new(Req)))
		if err != nil {
			return nil, err
		}
		endpoint, err := vetExchangeEndpoint(ctx, c.endpoints, exchange, call.op)
		if err != nil {
			return nil, err
		}
		to := rawTarget{leg: c.rawPool, baseURL: endpoint}
		return rawCall[Res](ctx, to, call.op, call.procedure, cc.rawBody)
	}
	sent, err := ownCopy(call.verb, msg)
	if err != nil {
		return nil, err
	}
	endpoint, err := vetExchangeEndpoint(ctx, c.endpoints, sent.GetExchange(), call.op)
	if err != nil {
		return nil, err
	}
	client := c.exchanges.clientFor(endpoint)
	send := func(ctx context.Context, req *connectrpc.Request[Req]) (*connectrpc.Response[Res], error) {
		return call.send(client, ctx, req)
	}
	return answered(ctx, call.op, send, (*Req)(sent))
}
