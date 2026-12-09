package connect

import (
	"context"
	"errors"
	"fmt"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// BrokerClient is the Connect client for BrokerService.
//
// It is a SEPARATE constructor rather than a second surface on the exchange
// client because the two speak to different parties. A Broker is not an
// Exchange: it fans a query out across Exchanges it knows and relays back what
// they offered, so its address is the Broker's, not any Exchange's. Hanging both
// off one base URL would mean one of the two was always pointed at the wrong
// party.
//
// It shares the exchange client's plumbing — the same signing transport, the same
// cross-cutting interceptors, the same fail-closed offer Verifier — so the two
// faces cannot drift in how they sign, correlate, validate or verify.
type BrokerClient struct {
	rpc      forav1connect.BrokerServiceClient
	verifier core.Verifier
	// requester is the agent identity a Broker resolves the caller from: the
	// default of every call that names none of its own (WithCallRequester).
	requester *forav1.Requester
	// signer signs the detached acceptances a relayed purchase carries — the same
	// key that signs the transport, because the protocol carries one agent identity.
	signer helpers.Signer
	// signatureAgent is the WBA directory this client signs as. A Broker requires
	// requester.domain to name it, so Execute checks the two agree before sending.
	signatureAgent string
	// identity is the Broker's identity host (NewIdentifiedBrokerClient), the zero
	// Host when the client was built without one.
	identity helpers.Host
}

// NewBrokerClient builds a BrokerClient against a Broker's base URL. It accepts
// the same option type as NewClient, but only the options a discovery call has
// any use for actually do anything, and two of those need care:
//
//   - WithOfferKey holds ONE Exchange's offer-verifying key, which is
//     the wrong shape here. Broker fan-out returns offers minted by different
//     Exchanges, so every other Exchange's offer lands in Rejected. Inject
//     WithKeyResolver instead — the resolvers tier ships one that resolves each
//     issuing Exchange's own key.
//   - A requester is REQUIRED: WithRequester, or WithCallRequester on each call. A
//     Broker resolves the calling agent from it and declines a request that names
//     none, so Resolve and Execute refuse a call that has neither locally rather
//     than spending a round trip to be told.
//   - WithSigner and WithSignatureAgent are required by Execute: a relayed purchase
//     carries acceptances signed with the agent's key, and a Broker refuses a
//     requester.domain that does not name the directory the request is signed from.
//
// The options that do nothing here are the ones belonging to legs a Broker client
// does not have: WithAgentKey, WithProofWindow and WithContentTimeout /
// WithMaxContentBytes configure the delivery fetch; WithEndpointResolver and
// WithGuardedBaseTransport configure the offer-derived leg. Both legs live on the
// exchange client. Passing them here is silently inert rather than an error, so
// one shared option set can build both faces.
//
// BrokerService carries two methods, Resolve and ExecuteTransaction, and this type
// has one verb for each.
func NewBrokerClient(baseURL string, opts ...ClientOption) *BrokerClient {
	cfg := resolvedConfig(opts...)
	httpClient, connectOpts, verifier := plumbing(cfg)
	return &BrokerClient{
		rpc:            forav1connect.NewBrokerServiceClient(httpClient, baseURL, connectOpts...),
		verifier:       verifier,
		requester:      cfg.requester,
		signer:         cfg.signer,
		signatureAgent: cfg.signatureAgent,
	}
}

// NewIdentifiedBrokerClient builds a BrokerClient for the Broker whose identity host is
// identity and whose BrokerService is at endpoint. The identity is what a presentation
// the agent sends through this Broker names in aud, and it can differ from the
// endpoint's host. Before it returns, it reads the WBA directory at identity and
// requires it to answer 200 with at least one key that verifies now, under the rules a
// verifier applies (resolvers.WBAKeyResolver.ActiveKey): Ed25519 and not of low order,
// inside its validity window, and not revoked, with the directory's revocation list
// read when it names one. Otherwise it returns no client, and a CallError that wraps
// the resolver's error: CallNotSent when the directory lists no key that verifies now,
// CallUnreachable when it or its revocation list cannot be read.
//
// The identity host is the operator's, as the Broker's endpoint is, so the read takes
// the Broker calls' own leg: WithHTTPClient's client, with its Timeout, over its
// transport, used as given, or a transport with no proxy that trusts WithRootCAs's
// pool. The other options are NewBrokerClient's.
func NewIdentifiedBrokerClient(
	ctx context.Context, identity helpers.Host, endpoint string, opts ...ClientOption,
) (*BrokerClient, error) {
	const op = "new identified broker client"
	if identity.IsZero() {
		return nil, malformed(op, errors.New("no identity host"))
	}
	cfg := resolvedConfig(opts...)
	keys := resolvers.NewWBAKeyResolver(resolvers.WBAKeyResolverOptions{HTTP: cfg.homeReadClient()})
	if _, _, err := keys.ActiveKey(ctx, identity); err != nil {
		return nil, readFailure(op, fmt.Errorf("the identity host %s: %w", identity, err),
			helpers.ErrUnknownKey, helpers.ErrKeyOutsideWindow)
	}
	b := NewBrokerClient(endpoint, opts...)
	b.identity = identity
	return b, nil
}

// Identity returns the Broker's identity host, the aud of a presentation the agent
// sends through it, or the zero Host for a client NewBrokerClient built.
func (b *BrokerClient) Identity() helpers.Host { return b.identity }

// Resolve runs discovery through the Broker, which fans out to the Exchanges it
// knows and returns one group per requested URI.
//
// Every returned offer is verified through the SAME fail-closed Verifier
// Discover uses — not a second verification path. Broker-relayed offers are
// precisely the case that rule exists for: the Broker forwards offers it did not
// mint, and an unverified relay can steer an agent's selection with doctored
// terms that only fail later, at the purchase.
//
// A resolve that finds nothing is a SUCCESSFUL answer carrying a typed reason,
// not an error: the whole-call reason lands on DiscoveryResult.AbsenceReason and
// the per-URI ones on each group. Only a genuine fault returns an error.
//
// Resolve carries no idempotency key. Pure discovery buys nothing and changes
// nothing, so there is nothing for a server to deduplicate — the request message
// has no such field.
//
// The request is CLONED before ver and the requester are filled in, so the message
// the caller built stays untouched. Both are filled only when EMPTY: a value the
// caller set is theirs. The requester filled in is the call's (WithCallRequester),
// else the client's. A discovery must name its requester and a Broker refuses
// one that names none, so leaving it to every caller to remember
// would make the identity the client already holds useless exactly where it is
// needed.
func (b *BrokerClient) Resolve(
	ctx context.Context,
	req *forav1.DiscoveryRequest,
	opts ...CallOption,
) (core.DiscoveryResult, error) {
	const op = "resolve"
	msg, err := sendConfigured(ctx, configuredCall[forav1.DiscoveryRequest, forav1.DiscoveryResponse]{
		verb: newVerb(op, func(sent *forav1.DiscoveryRequest) error {
			stampDiscovery(&sent.Ver, &sent.Requester, requesterFor(opts, b.requester))
			// Refused locally rather than sent: a Broker resolves the calling agent
			// from the requester and declines a request that names none, so this is a
			// verdict the client already knows, and naming the remedy beats relaying
			// "requester required" from a round trip away. Execute refuses the same way.
			if sent.Requester == nil {
				return errors.New("no requester configured; a Broker resolves who is asking (see WithRequester)")
			}
			return nil
		}),
		send: b.rpc.Resolve,
	}, req)
	if err != nil {
		return core.DiscoveryResult{}, err
	}
	return b.discoveryResult(ctx, msg), nil
}

func (b *BrokerClient) discoveryResult(ctx context.Context, msg *forav1.DiscoveryResponse) core.DiscoveryResult {
	return core.DiscoveryResult{
		Groups: b.verifier.SortGroups(ctx, msg.GetOfferGroups()),
		// The raw field, not the getter: an absent optional enum and the
		// unspecified value are different answers, and a getter collapses them.
		AbsenceReason: msg.AbsenceReason,
		// A DiscoveryResponse names no single Exchange and carries no rate-limit
		// signal — each offer carries its own issuing domain instead.
	}
}

// Execute buys VERIFIED offers through the Broker in one call, however many
// Exchanges issued them (BrokerService.ExecuteTransaction).
//
// The client builds the same TransactionRequest a direct purchase sends — every
// item with the agent's detached AgentAcceptance, and one AgentRequestAcceptance
// over the complete ordered set — and stamps ver and the requester: the call's
// (WithCallRequester), else the client's (WithRequester).
// The Broker re-packages it: it groups the items by each offer's exchange, sends
// one sub-request per Exchange signed with its own key, and combines the answers.
// The acceptances travel in each sub-request body, so every Exchange still
// verifies the agent's consent. The idempotency key is the action's, minted fresh
// unless WithIdempotencyKey pins one; the Broker forwards it unchanged to every
// Exchange, so a retry with the same key is answered from each Exchange's stored
// result.
//
// Refused locally, with nothing sent: no signer (CallNotSignable); no requester,
// or one with an empty id or domain; no Signature-Agent, one the signer would
// refuse (the reader its signer uses), or a requester.domain that is not the host of the directory this client
// signs as; no offers, an item that carries no offer (such as the zero
// VerifiedOffer), and an offer that names no exchange (all CallMalformed). Which one a
// request with several faults is refused for is not part of the contract. The requester.domain check mirrors the
// Broker's own, which it refuses with request_auth_failure SIGNATURE_INVALID.
// Each refusal carries a helpers.RefusalError naming its reason token.
//
// An Exchange that refused the Broker's whole sub-request is NOT an error here:
// the call succeeds, and each affected item carries the refusal in
// TransactionResultItem.Refusal while the other Exchanges' items come back
// unchanged. A refusal whose code is "unavailable" or "deadline_exceeded" leaves
// the item's outcome unknown — the Exchange may have bought it before the answer
// was lost — and Totals does not count it; retry the same request with the same
// idempotency key to settle it, through this Broker, another one or directly:
// each Exchange scopes the key to the agent whatever the route. Only the Broker's
// own refusals — a bad signature, a malformed
// request, an Exchange it cannot route to or does not approve — return an error,
// and then nothing was bought.
//
// Each item's retrieval_endpoint is returned exactly as the issuing Exchange
// signed it, as Client.Execute returns its own. Verifying it is the delivery
// edge's job.
func (b *BrokerClient) Execute(
	ctx context.Context,
	offers []core.VerifiedOffer,
	opts ...CallOption,
) (*forav1.BrokerTransactionResponse, error) {
	const op = "broker execute"
	return buy(ctx, purchase{
		op: op, signer: b.signer, requester: b.requester, offers: offers,
		vet: func(op string, requester *forav1.Requester) error {
			return requireRequesterIsSigner(op, requester, b.signatureAgent)
		},
		admit: requireRoutable, opts: opts,
	}, b.rpc.ExecuteTransaction)
}
