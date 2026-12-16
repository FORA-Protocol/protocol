package connectserver

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"

	connectrpc "connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// EntitlementIssuer is what an issuer implements to serve EntitlementService. The SDK
// verifies each request's signature before it calls it, and passes the agent the
// signature identifies: the host of the WBA directory the caller signed from, whose
// key verified the signature (helpers.VerifiedRequest.SignerHost). No password, token
// or requested scope reaches it.
//
// IssueEntitlements returns what the issuer's system of record grants that agent: an
// ISSUED answer with entitlements and renew_after, ENROLLMENT_REQUIRED with an
// enrollment block, or PENDING with renew_after. GetSubscriptionStatus mints nothing
// and returns the agent's subscriptions, an empty list for an agent the issuer does not
// know. A refusal is a *connect.Error with the standard code: permission_denied (not
// entitled), unavailable with a Retry-After header (an outage), or resource_exhausted
// (back off). The SDK stamps ver on a copy of each answer, so one message may answer
// several requests.
type EntitlementIssuer interface {
	IssueEntitlements(ctx context.Context, agent helpers.Host) (*forav1.IssueEntitlementsResponse, error)
	GetSubscriptionStatus(ctx context.Context, agent helpers.Host) (*forav1.GetSubscriptionStatusResponse, error)
}

// NewEntitlementServiceHandler mounts EntitlementService for the issuer whose identity
// host is self, under the same stack as the other services: request id, the request
// signature verified with agents, validation and the error detail. The agent is the
// host of the directory the outermost signature's Signature-Agent names, which is an
// identity only when the key that verified the signature came from that directory, so
// agents is a helpers.DirectoryKeyResolver, such as a resolvers.WBAKeyResolver over
// the agents' WBA directories, and it is the handler's one key source. Like a handler
// without a ReplayStore, it panics when agents is nil or when opts set another key
// source (WithKeyResolver or WithRequestKeyResolver).
//
// A request whose issuer field does not name self is refused as invalid_argument,
// with an ErrorDetail whose domain is the service, before the issuer is asked. A
// request that names no caller the outermost signature identifies is refused as
// unauthenticated, with a request_auth_failure detail (SIGNATURE_INVALID) whose domain
// is the service, as the invalid_argument refusal's is.
func NewEntitlementServiceHandler(
	self helpers.Host, issuer EntitlementIssuer, agents helpers.DirectoryKeyResolver, opts ...ServerOption,
) (string, http.Handler) {
	if agents == nil {
		panic("connectserver: the EntitlementService needs the agents' directory key resolver")
	}
	if cfg := applyServerOptions(opts); cfg.resolver != nil || cfg.requestKeys != nil {
		panic("connectserver: the EntitlementService resolves keys only through agents; " +
			"WithKeyResolver and WithRequestKeyResolver set a second key source")
	}
	return mount[forav1connect.EntitlementServiceHandler](entitlementService{self: self, issuer: issuer},
		forav1connect.NewEntitlementServiceHandler, append(slices.Clip(opts), WithKeyResolver(agents)))
}

// entitlementService adapts an EntitlementIssuer to the generated handler.
type entitlementService struct {
	self   helpers.Host
	issuer EntitlementIssuer
}

func (s entitlementService) IssueEntitlements(
	ctx context.Context, req *connectrpc.Request[forav1.IssueEntitlementsRequest],
) (*connectrpc.Response[forav1.IssueEntitlementsResponse], error) {
	agent, err := s.caller(ctx, req.Header(), req.Msg.GetIssuer())
	if err != nil {
		return nil, err
	}
	res, err := s.issuer.IssueEntitlements(ctx, agent)
	if err != nil {
		return nil, err
	}
	return stamped(res, func(m *forav1.IssueEntitlementsResponse) *string { return &m.Ver }), nil
}

func (s entitlementService) GetSubscriptionStatus(
	ctx context.Context, req *connectrpc.Request[forav1.GetSubscriptionStatusRequest],
) (*connectrpc.Response[forav1.GetSubscriptionStatusResponse], error) {
	agent, err := s.caller(ctx, req.Header(), req.Msg.GetIssuer())
	if err != nil {
		return nil, err
	}
	res, err := s.issuer.GetSubscriptionStatus(ctx, agent)
	if err != nil {
		return nil, err
	}
	return stamped(res, func(m *forav1.GetSubscriptionStatusResponse) *string { return &m.Ver }), nil
}

// stamped is the response that carries the issuer's answer res: a copy of it, with ver,
// the field ver returns, set to the protocol version. The issuer's own message is never
// written, so an issuer may answer several requests with one message.
func stamped[T any, M interface {
	*T
	proto.Message
}](res M, ver func(M) *string) *connectrpc.Response[T] {
	out := proto.CloneOf(res)
	*ver(out) = helpers.ProtocolVersion
	return connectrpc.NewResponse((*T)(out))
}

// caller checks that the request names this issuer and returns the agent: the host of
// the WBA directory of the outermost signature the verify middleware proved, when that
// directory's key verified it (SignerHost).
func (s entitlementService) caller(ctx context.Context, header http.Header, issuer string) (helpers.Host, error) {
	named, err := helpers.ParseHost(issuer)
	if err != nil || named != s.self {
		msg := fmt.Sprintf("issuer %q does not name this issuer", issuer)
		return helpers.Host{}, AttachErrorDetail(connectrpc.NewError(connectrpc.CodeInvalidArgument, errors.New(msg)),
			forav1connect.EntitlementServiceName, msg, nil)
	}
	signer, ok := helpers.OutermostSigner(header, helpers.AllSignaturesFromContext(ctx))
	if !ok {
		return helpers.Host{}, unidentified(errors.New("the request names no caller"))
	}
	agent, err := signer.SignerHost()
	if err != nil {
		return helpers.Host{}, unidentified(err)
	}
	return agent, nil
}

// unidentified is the refusal of a request whose caller the signatures do not identify:
// unauthenticated, with a request_auth_failure detail (SIGNATURE_INVALID) under the
// service's domain.
func unidentified(err error) error {
	return AttachDetail(connectrpc.NewError(connectrpc.CodeUnauthenticated, err),
		helpers.RequestAuthFailureDetail(forav1connect.EntitlementServiceName, err.Error(),
			forav1.RequestAuthFailureReason_REQUEST_AUTH_FAILURE_REASON_SIGNATURE_INVALID))
}
