// Package connect is the opt-in Connect-Go CLIENT binding over the transport-neutral
// sdk/go/core L2 substance. It carries the agent verb set — Discover, Resolve,
// Execute and ExecuteBatch, the Broker purchase BrokerClient.Execute, ReportUsage,
// Dispute and the low-tier content Fetch — the account-setup
// verb set — Register and GetAccountStatus — and the publisher verb set —
// PushResources, RemoveResources and RefreshCatalog — and the operator verb set —
// SetTenantFeeRate, SetReportingPolicy, RequestDomainVerification and
// ConfirmDomainVerification — and the entitlement verb set — IssueEntitlements and
// GetSubscriptionStatus — across six client constructors: NewClient for an
// Exchange, NewBrokerClient for a Broker, NewIdentifiedBrokerClient for a Broker
// whose identity host it checks first and names as a presentation's aud,
// NewCatalogClient for an Exchange's CatalogService, NewAdminClient for the
// operator plane and NewEntitlementClient for an issuer's EntitlementService,
// which are different parties or different addresses and so cannot share one base
// URL. A seventh constructor, NewRenewer, builds a Renewer, which keeps an agent's
// entitlements current in an EntitlementStore through the entitlement calls.
//
// A purchase returns its delivery URLs as the Exchange issued them; verifying one
// is the delivery edge's job when Fetch presents it. The client carries what a
// conformance harness needs to read a service's answers through it: strict response
// decoding (WithStrictDecoding), the Connect code of every peer answer
// (CallError.Code), and the status and header fields of every refusal
// (CallError.Status, CallError.Header).
//
// The account verbs sit on NewClient rather than on a constructor of their own because
// they are the same party holding the same key: an account is per-Exchange and
// which Exchange is the agent's choice per call, so they route off the request's
// own exchange field exactly as a usage report does, rather than against a
// configured origin.
//
// Around those sit the configurable client itself (sign face as a signing
// RoundTripper, request-id/validate interceptors, the fail-closed offer Verifier),
// the routing tier that resolves an offer's Exchange from that Exchange's own
// manifest and vets it before anything signed is sent, the CallError taxonomy that
// tells a refusal from a failure from a local decline, the shared bidirectional
// protovalidate interceptor (NewValidateInterceptor, the single definition the
// server binding also composes), and the READ direction of the reference-implementation ADR-019
// ErrorDetail↔Connect bridge (ErrorDetailFrom — a client reads the typed error
// detail behind a failure, whether a peer sent it, the content leg synthesized it
// from an edge's refusal token, or a registration pre-check synthesized it from the
// schema failures it found before sending).
//
// It depends one-directionally on core (Verifier, DiscoveryResult, VerifiedOffer
// guard, signing transport, ReplayStore) and on resolvers for the one thing this
// package must not do itself — dial. Every leg that dials an address another party
// named runs on the resolvers tier's guarded transport, or on the caller's own
// (WithPeerTransport) under the https check, one rule for every such leg
// (internal/peerleg): the content fetch, the offer-derived RPC leg, the
// EntitlementClient calls and a Renewer's fora.json read. core and helpers stay
// Connect-free.
//
// The SERVER binding is a SEPARATE package, sdk/go/connectserver
// (NewExchangeServiceHandler + the verify http-seam + AsConnectError / reject→code).
// Splitting client and server into two packages lets each expose BARE, symmetric
// option names — both have their own WithKeyResolver, WithRequestIDFunc,
// WithInterceptors — with no cross-face collision. connectserver
// imports this package for NewValidateInterceptor;
// the edge is one-directional (connectserver → connect → core), no cycle.
//
// # Import name clash (consumers: alias one)
//
// This package is named "connect" and the Connect-Go framework is imported from
// "connectrpc.com/connect", whose package is ALSO named "connect". Inside this
// package the framework is aliased as `connectrpc "connectrpc.com/connect"` to
// avoid the self-clash. A CONSUMER that imports BOTH this package
// (github.com/FORA-Protocol/protocol/sdk/go/connect) and connectrpc.com/connect
// MUST alias one of them, e.g.:
//
//	import (
//		foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
//		"connectrpc.com/connect"
//	)
package connect
