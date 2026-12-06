package connect

import (
	"context"

	foraadminv1 "github.com/FORA-Protocol/protocol/gen/go/fora/admin/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/admin/v1/foraadminv1connect"
	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
)

// AdminClient is the operator's client: every RPC of fora.admin.v1.AdminService —
// the tenant fee rate and the tenant reporting policy — and the two
// domain-verification RPCs of fora.v1.ExchangeService a provider runs before its
// first catalog push.
//
// Both services are reached at the ONE base URL the client is built with, each at
// its own Connect path. The contract keeps AdminService off the public agent-facing
// listener, so a deployment that serves the admin listener and the Exchange endpoint
// at different addresses builds one AdminClient per address and calls each one's
// verbs there.
//
// The admin plane carries no RFC 9421 request signing, and its two setters are
// full-replace overwrites, so they carry no idempotency key. The client still signs
// when WithSigner is set — harmless to a peer that does not verify, and what a
// domain-verification request needs at an Exchange that does. Every verb fills an
// empty ver, so the caller's own value wins; the two domain-verification requests
// name their recipient in exchange and are refused before anything is sent when it
// is missing or not a bare domain, as the catalog verbs are. Every verb takes the
// per-call options, none of which applies to an operator call.
type AdminClient struct {
	admin    foraadminv1connect.AdminServiceClient
	exchange forav1connect.ExchangeServiceClient
}

// NewAdminClient builds an AdminClient against baseURL. It takes the client options
// every face takes; the agent-only ones (the requester, the offer key, the delivery
// and endpoint resolvers) are inert here.
func NewAdminClient(baseURL string, opts ...ClientOption) *AdminClient {
	cfg := resolvedConfig(opts...)
	httpClient, connectOpts, _ := plumbing(cfg)
	return &AdminClient{
		admin:    foraadminv1connect.NewAdminServiceClient(httpClient, baseURL, connectOpts...),
		exchange: forav1connect.NewExchangeServiceClient(httpClient, baseURL, connectOpts...),
	}
}

// SetTenantFeeRate replaces the tenant's fee rate and operator note
// (AdminService.SetTenantFeeRate) and returns the rate as persisted.
func (a *AdminClient) SetTenantFeeRate(
	ctx context.Context, req *foraadminv1.SetTenantFeeRateRequest, _ ...CallOption,
) (*foraadminv1.SetTenantFeeRateResponse, error) {
	const op = "set tenant fee rate"
	prepare := func(sent *foraadminv1.SetTenantFeeRateRequest) error {
		stampVer(&sent.Ver)
		return nil
	}
	return sendConfigured(ctx, configuredCall[foraadminv1.SetTenantFeeRateRequest, foraadminv1.SetTenantFeeRateResponse]{
		verb: newVerb(op, prepare),
		send: a.admin.SetTenantFeeRate,
	}, req)
}

// SetReportingPolicy replaces the tenant's reporting policy
// (AdminService.SetReportingPolicy) and returns the policy as persisted.
func (a *AdminClient) SetReportingPolicy(
	ctx context.Context, req *foraadminv1.SetReportingPolicyRequest, _ ...CallOption,
) (*foraadminv1.SetReportingPolicyResponse, error) {
	const op = "set reporting policy"
	prepare := func(sent *foraadminv1.SetReportingPolicyRequest) error {
		stampVer(&sent.Ver)
		return nil
	}
	return sendConfigured(
		ctx,
		configuredCall[foraadminv1.SetReportingPolicyRequest, foraadminv1.SetReportingPolicyResponse]{
			verb: newVerb(op, prepare),
			send: a.admin.SetReportingPolicy,
		},
		req,
	)
}

// RequestDomainVerification asks the Exchange for a domain-verification challenge
// (ExchangeService.RequestDomainVerification): a token the provider serves at its
// domain before confirming.
func (a *AdminClient) RequestDomainVerification(
	ctx context.Context, req *forav1.DomainVerificationRequest, _ ...CallOption,
) (*forav1.DomainVerificationChallenge, error) {
	const op = "request domain verification"
	prepare := func(sent *forav1.DomainVerificationRequest) error {
		return stampAddressed(op, &sent.Ver, sent.GetExchange())
	}
	return sendConfigured(ctx, configuredCall[forav1.DomainVerificationRequest, forav1.DomainVerificationChallenge]{
		verb: newVerb(op, prepare),
		send: a.exchange.RequestDomainVerification,
	}, req)
}

// ConfirmDomainVerification tells the Exchange the challenge is in place and,
// optionally, registers the delivery endpoint's verification key
// (ExchangeService.ConfirmDomainVerification).
func (a *AdminClient) ConfirmDomainVerification(
	ctx context.Context, req *forav1.DomainVerificationConfirmation, _ ...CallOption,
) (*forav1.DomainVerificationResult, error) {
	const op = "confirm domain verification"
	prepare := func(sent *forav1.DomainVerificationConfirmation) error {
		return stampAddressed(op, &sent.Ver, sent.GetExchange())
	}
	return sendConfigured(ctx, configuredCall[forav1.DomainVerificationConfirmation, forav1.DomainVerificationResult]{
		verb: newVerb(op, prepare),
		send: a.exchange.ConfirmDomainVerification,
	}, req)
}
