package connect

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	connectrpc "connectrpc.com/connect"

	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/endpointrule"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/hostredact"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/lrucache"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// Routing a call to the Exchange that issued an offer.
//
// There are three kinds of destination, and the difference decides how much
// checking a call needs. The Broker and the home Exchange come from the client's
// own configuration and are trusted as far as that configuration is. The Exchange
// a usage report goes to is named inside an OFFER, which arrived over the
// network — so an actor who can influence an offer can influence that address.
//
// A signature covers the DOMAIN; it says nothing about where that domain's
// endpoint lives, or where its DNS points. That is why the address is resolved
// from the Exchange's own manifest and then checked, rather than taken on trust
// or, worse, read from configuration.

// EndpointResolver turns a signed exchange domain into the origin that Exchange
// advertises for itself. It is an interface so a test can drive reporting without
// standing up a manifest server — and, more to the point, so this package has no
// way to accept a report endpoint from configuration.
//
// An implementation's ERROR decides how a caller is told to react, so it is part
// of the contract rather than an implementation detail. A failure that is a
// VERDICT — the host is unusable, the host is not allowed, the manifest carries a
// version this reader does not accept, advertises no endpoint, or advertises one
// that must not be used — MUST wrap helpers.ErrInvalidHost,
// resolvers.ErrManifestVersionRefused, resolvers.ErrNoEndpoint or
// resolvers.ErrEndpointRefused; those four surface as CallNotSent, which tells
// the caller not to retry.
// Anything else is read as a transport failure and reported as CallUnreachable,
// i.e. worth retrying. An implementation that returns a bare error for a refusal
// therefore has its final answer retried indefinitely.
type EndpointResolver interface {
	ResolveEndpoint(ctx context.Context, host string) (string, error)
}

// RegistrationRequirementsReader reports what one Exchange asks of a registration.
// It is an interface for the same two reasons the endpoint seam is one: a test can
// drive a registration without standing up a manifest server, and this package has
// no way to accept a terms digest or a schema from configuration — the only way to
// skip the read is to set RegisterRequest.terms_digest, where the signature covers
// it.
//
// An implementation MUST NOT serve the answer from a cache. The contract requires a
// registering client to read the digest from a freshly fetched manifest, so a cached
// one breaks the rule the field exists to record.
//
// Its ERROR decides how a caller is told to react, as the endpoint seam's does. A
// failure that is a VERDICT — the domain is unusable, the deployment excludes it,
// the document served is not an Exchange's, or it is one this reader cannot use —
// MUST wrap helpers.ErrInvalidHost, resolvers.ErrExchangeNotPermitted,
// resolvers.ErrManifestNotExchange or resolvers.ErrManifestUnusable; those four
// surface as CallNotSent, which tells the caller not to retry. Anything else is read
// as a transport failure and reported as CallUnreachable, i.e. worth retrying. An
// implementation that returns a bare error for a refusal therefore has its final
// answer retried indefinitely.
//
// ErrManifestUnusable is the seam's word for "the document arrived and cannot be
// read for what a registration owes". The SDK's own reader reaches it for a document
// version it cannot classify, and treats its other two disappointments as absence or
// as a transport failure. An implementation STRICTER than that one — validating the
// whole document, or applying a narrower version rule — reaches for the same word,
// and would otherwise hold a final answer this seam reported as transient.
//
// Note which sentinel that is NOT. resolvers.ErrManifestVersionRefused belongs to the
// endpoint seam and is absent from the four above on purpose: the two vocabularies
// are disjoint, one answering whether an endpoint may be dialled and this one whether
// a document can be read. An implementation that wraps the endpoint sentinel for a
// version refusal here has its verdict read as a transport failure.
type RegistrationRequirementsReader interface {
	ResolveRegistrationRequirements(
		ctx context.Context, exchange string,
	) (resolvers.RegistrationRequirements, error)
}

// vetExchangeEndpoint resolves exchangeDomain to an origin a signed call may be
// sent to, or refuses — naming the check that declined, and classifying it by
// CAUSE. "The Exchange said no", "we could not reach it" and "we refused to dial
// it" are three different outcomes calling for three different responses, and
// only the class tells them apart: a verdict is final, a transport failure is
// worth retrying.
//
// The checks that decline a call read in one function: they are the part that
// grows, and seeing them together is what makes it evident that no branch falls
// through to the send. Only the classification of a resolver's failure is apart,
// in resolveFailure.
func vetExchangeEndpoint(ctx context.Context, resolver EndpointResolver, exchangeDomain, op string) (string, error) {
	if resolver == nil {
		return "", notSent(op, errors.New("no endpoint resolver configured"))
	}
	if exchangeDomain == "" {
		return "", notSent(op, errors.New("no exchange domain to route to; it comes from the signed offer"))
	}
	// A plain hostname, checked here even if the caller checked it. The resolver
	// builds its URL by concatenating this value, so a path or query smuggled
	// through would choose what gets fetched; this package owns the call and
	// cannot rely on every present and future caller having vetted it.
	bare, err := helpers.IsBareHost(exchangeDomain)
	if err != nil {
		return "", notSent(
			op,
			fmt.Errorf("exchange %q is not a usable domain: %w", hostredact.Userinfo(exchangeDomain), err),
		)
	}
	if !bare {
		return "", notSent(op, fmt.Errorf(
			"exchange %q is not a bare domain, refusing to resolve it",
			hostredact.Userinfo(exchangeDomain)))
	}
	endpoint, err := resolver.ResolveEndpoint(ctx, exchangeDomain)
	if err != nil {
		return "", resolveFailure(err, exchangeDomain, op)
	}
	// Re-checked here even though the SDK's own resolver already refuses such an
	// endpoint. The resolver is an injectable seam: a caller may supply one, and
	// this package cannot make a signed call conditional on a stranger's
	// implementation having remembered the rule. The cost is string work on a path
	// that just did a network fetch.
	//
	// The SAME predicate both times, deliberately. Stated twice it drifts, and a
	// half-mirrored version of this rule is how a signed call ends up carrying
	// credentials the SDK never chose.
	if err := endpointrule.Vet(exchangeDomain, endpoint); err != nil {
		return "", notSent(op, fmt.Errorf(
			"refusing to send a signed call to the endpoint exchange %q advertises: %w",
			exchangeDomain, err))
	}
	return endpoint, nil
}

// resolveFailure is the CallError for a failed endpoint resolution.
func resolveFailure(err error, exchangeDomain, op string) error {
	// Classified by CAUSE, not by position. Reaching the manifest is a network
	// operation, and a DNS blip or a 500 from an otherwise healthy Exchange is
	// TRANSIENT — reporting it as a refusal would tell a caller "we declined to
	// send this, do not retry" and permanently drop a usage report over a
	// momentary outage. Only a verdict is a refusal: the value was not a usable
	// host, the host was not allowed, the manifest was read and advertises no
	// endpoint at all, or it advertises one the resolver will not hand back.
	//
	// ErrInvalidHost is in the set because the resolver checks the host itself
	// too, and a value that is not a host will not become one on a later attempt.
	// This package checks it before resolving, so the SDK's own resolver never
	// reaches here that way — an injected one can.
	return readFailure(op, fmt.Errorf("resolve exchange %q: %w", exchangeDomain, err),
		helpers.ErrInvalidHost, resolvers.ErrManifestVersionRefused, resolvers.ErrNoEndpoint, resolvers.ErrEndpointRefused)
}

// readFailure is the CallError of a read a call needs before it sends, such as a
// manifest or a key directory: a verdict, one of the sentinels given, is CallNotSent
// and final; anything else is a transport failure, CallUnreachable, and worth retrying.
func readFailure(op string, err error, verdicts ...error) *CallError {
	kind := CallUnreachable
	if isAny(err, verdicts...) {
		kind = CallNotSent
	}
	return &CallError{Kind: kind, Op: op, Err: err}
}

// maxPooledExchanges bounds the per-origin client pool. Which Exchanges appear is
// driven by incoming offers, so the key space is open-ended and caller-influenced
// — an unbounded map is somewhere an authenticated caller can make the process
// grow without limit. A real deployment talks to a handful of Exchanges.
const maxPooledExchanges = 256

// exchangePool caches one Connect client per vetted origin over the SDK's shared
// bounded map, which carries the eviction policy and the reason for it.
//
// Every pooled client shares the ONE signing HTTP client, so a cached client
// still signs as the agent of the CURRENT request. The pool caches transport
// plumbing, never identity.
type exchangePool struct {
	http    connectrpc.HTTPClient
	opts    []connectrpc.ClientOption
	clients *lrucache.Cache[string, forav1connect.ExchangeServiceClient]
}

func newExchangePool(httpClient *http.Client, opts ...connectrpc.ClientOption) *exchangePool {
	return &exchangePool{
		http:    httpClient,
		opts:    opts,
		clients: lrucache.New[string, forav1connect.ExchangeServiceClient](maxPooledExchanges),
	}
}

// clientFor returns the cached client for origin, creating it on first use.
func (p *exchangePool) clientFor(origin string) forav1connect.ExchangeServiceClient {
	return p.clients.GetOrCreate(origin, func(o string) forav1connect.ExchangeServiceClient {
		return forav1connect.NewExchangeServiceClient(p.http, o, p.opts...)
	})
}
