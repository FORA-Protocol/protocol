package connect

import (
	"context"
	"errors"
	"fmt"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/wbadir"
)

// purchase is what every purchase verb builds a TransactionRequest from: the
// agent's identity and custody, the offers it accepts, and the key the action is
// identified by. The three verbs that buy — Client.Execute, Client.ExecuteBatch
// and BrokerClient.Execute — differ in which offers they admit and where the
// request goes, never in how the request is built, so the building lives here
// once.
type purchase struct {
	op        string
	signer    helpers.Signer
	requester *forav1.Requester
	offers    []core.VerifiedOffer
	// vet is the verb's own rule on the requester, nil when it has none: the
	// Broker's requireRequesterIsSigner. admit is the verb's own rule on the offers
	// it accepts: requireOneExchange for a direct purchase, requireRoutable for a
	// relayed one. buildTransaction runs each where the value it reads has been
	// checked, as its comment states.
	vet   func(op string, requester *forav1.Requester) error
	admit func(op string, offers []*forav1.Offer) error
	opts  []CallOption
}

// The reason tokens of a purchase's local refusals, from the conformance
// vocabulary (sdk/parity/reasons.json). Each refusal is a CallError whose cause
// is a helpers.RefusalError carrying one of them; the purchase-refusal corpus
// records them, and the Python and TypeScript clients report the same tokens.
const (
	reasonNoRequester                   = "no_requester"
	reasonUnnamedRequester              = "unnamed_requester"
	reasonNoSigner                      = "no_signer"
	reasonNoOffers                      = "no_offers"
	reasonNoOffer                       = "no_offer"
	reasonMixedExchanges                = "mixed_exchanges"
	reasonUnaddressedOffer              = "unaddressed_offer"
	reasonSignatureAgentRequired        = "signature_agent_required"
	reasonSignatureAgentNotOrigin       = "signature_agent_not_origin"
	reasonSignatureAgentNotKeyDirectory = "signature_agent_not_key_directory"
	reasonRequesterNotSigner            = "requester_not_signer"
)

// refused is a local refusal of kind CallMalformed whose Err is a helpers.RefusalError
// with reason as its token: a request this client will not build or send, a client it
// will not build, or an answer it will not return. It carries no answer's status or
// header. A purchase's one refusal of another kind, no signer, builds its CallError
// itself.
func refused(op, reason string, err error) *CallError {
	return malformed(op, &helpers.RefusalError{Reason: reason, Err: err})
}

// buildTransaction assembles and signs the TransactionRequest for p.
//
// Each item reflects its signed Offer back exactly as received at discovery and
// carries the agent's detached acceptance of that one offer. The request-level
// AgentRequestAcceptance over the complete ordered item set is attached when
// every offer names its Exchange; an item without one cannot appear in that
// payload, which requires a recipient per item. ver comes from
// helpers.ProtocolVersion — the constant generated from the proto, which every
// SDK stamps — never a literal.
//
// Every acceptance covers the offer, the requester and the idempotency key, so a
// retry that pins the same key reproduces byte-identical acceptance bytes. That
// is the deliberate-replay semantic, not an accident.
//
// The purchase verbs make all their own checks here, for every verb, so each check has
// one implementation: on the configuration they read (admitConfiguration), then on the
// offers (admitOffers). The transport can still refuse the call locally afterwards,
// without a helpers.RefusalError: on a direct purchase, for example, the signer refuses
// a Signature-Agent it cannot use when it signs the request, as for every signed call,
// with CallMalformed wrapping its helpers.ErrSignatureAgent* sentinel. A Broker
// purchase reads that value here first (requireRequesterIsSigner), so there it is
// refused with its token.
//
// Which check runs first is not part of the contract: an input with several faults
// may be refused for any of them, unless one check needs another's result. The order
// below follows only what a check reads: the verb's rule on the requester compares
// requester.domain with the directory the client signs as, so it runs after the signer
// and requester checks, and a check that reads an offer's fields runs after the check
// that each item carries an offer.
func buildTransaction(ctx context.Context, p purchase) (*forav1.TransactionRequest, error) {
	if err := admitConfiguration(p); err != nil {
		return nil, err
	}
	offers, err := admitOffers(p)
	if err != nil {
		return nil, err
	}
	allAddressed := true
	for _, offer := range offers {
		if offer.GetExchange() == "" {
			allAddressed = false
		}
	}
	key, err := idempotencyKeyFor(p.opts, "")
	if err != nil {
		return nil, malformed(p.op, err)
	}
	req := &forav1.TransactionRequest{
		Ver:            helpers.ProtocolVersion,
		IdempotencyKey: key,
		Requester:      p.requester,
		Items:          make([]*forav1.TransactionItem, 0, len(p.offers)),
	}
	for _, offer := range offers {
		acceptance, signErr := helpers.SignOfferAcceptanceWith(ctx, p.signer, offer, p.requester, key)
		if signErr != nil {
			return nil, notSignable(p.op, signErr)
		}
		req.Items = append(req.Items, &forav1.TransactionItem{
			Offer: offer,
			AgentAcceptance: &forav1.AgentAcceptance{
				Signature:          acceptance,
				SignatureAlgorithm: helpers.AcceptanceSignatureAlgorithm,
			},
		})
	}
	if allAddressed {
		requestAcceptance, signErr := helpers.SignRequestAcceptanceWith(ctx, p.signer, req)
		if signErr != nil {
			return nil, notSignable(p.op, signErr)
		}
		req.AgentRequestAcceptance = requestAcceptance
	}
	return req, nil
}

// buy sends the TransactionRequest built and signed from p, with the requester the
// call names (WithCallRequester) in place of the client's.
func buy[Res any](ctx context.Context, p purchase, send sendFunc[forav1.TransactionRequest, Res]) (*Res, error) {
	p.requester = requesterFor(p.opts, p.requester)
	req, err := buildTransaction(ctx, p)
	if err != nil {
		return nil, err
	}
	return answered(ctx, p.op, send, req)
}

// requireNamedRequester refuses a requester with an empty id or an empty domain.
// Every acceptance a purchase carries names the requester, and the protocol
// requires both fields, so the signer would refuse to sign anyway; refusing here
// reports the condition as CallMalformed, the configuration fault it is, rather
// than as a custody failure. The error wraps helpers.ErrAcceptanceRequesterEmpty.
func requireNamedRequester(op string, requester *forav1.Requester) error {
	var missing string
	switch {
	case requester.GetId() == "":
		missing = "requester.id"
	case requester.GetDomain() == "":
		missing = "requester.domain"
	default:
		return nil
	}
	return refused(op, reasonUnnamedRequester, fmt.Errorf(
		"%w: %s is empty; a purchase's acceptances name the requester, and both requester.id "+
			"and requester.domain are required (see WithRequester)",
		helpers.ErrAcceptanceRequesterEmpty, missing))
}

// admitConfiguration runs the checks on the client's own configuration: a
// signer, a named requester, and the verb's rule on the requester, which reads the
// requester and so runs after it is checked.
func admitConfiguration(p purchase) error {
	if p.signer == nil {
		// CallNotSignable, matching what Fetch answers for the same missing
		// holder: a caller branching on the kind sees one condition under one
		// class, whichever verb met it first.
		return notSignable(p.op, &helpers.RefusalError{
			Reason: reasonNoSigner,
			Err: errors.New(
				"no signer configured; a purchase carries a detached acceptance signed with the agent's own key (see WithSigner)"),
		})
	}
	if p.requester == nil {
		return refused(p.op, reasonNoRequester, errors.New(
			"no requester configured; the party that sells resolves who is buying (see WithRequester)"))
	}
	if err := requireNamedRequester(p.op, p.requester); err != nil {
		return err
	}
	if p.vet == nil {
		return nil
	}
	return p.vet(p.op, p.requester)
}

// admitOffers runs every check on the offers of a purchase: the list is not
// empty, each item carries an offer, and the verb's own rule (p.admit). The check
// that reads an offer's fields runs after the check that each item carries one. A
// carried offer is one a Verifier accepted, so its signature needs no check here. It
// returns the offers, one copy each, so the request
// is built from the offers that were checked.
func admitOffers(p purchase) ([]*forav1.Offer, error) {
	if len(p.offers) == 0 {
		return nil, refused(p.op, reasonNoOffers, errors.New("no offers to buy"))
	}
	offers := make([]*forav1.Offer, len(p.offers))
	for i, verified := range p.offers {
		if offers[i] = verified.Offer(); offers[i] == nil {
			return nil, refused(p.op, reasonNoOffer, fmt.Errorf(
				"item %d carries no offer; a VerifiedOffer comes from Verifier.Sort, "+
					"and its zero value carries none", i))
		}
	}
	if err := p.admit(p.op, offers); err != nil {
		return nil, err
	}
	return offers, nil
}

// requireOneExchange refuses a direct purchase whose offers were issued by more
// than one Exchange. A direct purchase goes to one Exchange, and that Exchange
// refuses a request carrying an item addressed to anyone else, so the verdict is
// already known here. A purchase across Exchanges is what BrokerClient.Execute is
// for.
func requireOneExchange(op string, offers []*forav1.Offer) error {
	first := offers[0].GetExchange()
	for i, offer := range offers[1:] {
		if offer.GetExchange() != first {
			return refused(op, reasonMixedExchanges, fmt.Errorf(
				"item %d is issued by %q and item 0 by %q; a direct purchase goes to one Exchange "+
					"(buy across Exchanges with BrokerClient.Execute)",
				i+1, offer.GetExchange(), first))
		}
	}
	return nil
}

// requireRoutable refuses a relayed purchase carrying an offer that names no
// Exchange. A Broker groups the items by each offer's exchange and dials that
// Exchange, so an offer without one has nowhere to go.
func requireRoutable(op string, offers []*forav1.Offer) error {
	for i, offer := range offers {
		if offer.GetExchange() == "" {
			return refused(op, reasonUnaddressedOffer, fmt.Errorf(
				"item %d names no exchange; a Broker routes each item to the Exchange its offer names", i))
		}
	}
	return nil
}

// requireRequesterIsSigner refuses a request whose requester.domain is not the
// host of the WBA directory this client signs as.
//
// A Broker verifies the agent's request signature against the key it resolves
// from the covered Signature-Agent directory, and then requires requester.domain
// to name that same directory: every Exchange the Broker relays to resolves the
// agent's acceptance keys from requester.domain, so a mismatch could only be
// refused there. The Broker refuses it first, with request_auth_failure
// SIGNATURE_INVALID, and so does this client, before anything is sent.
//
// The comparison is the recipient-identity rule: exact, case-folded, with an
// explicit :443 the same as no port. The directory's host is signerHost's, and a
// Signature-Agent it refuses is refused here with its token.
func requireRequesterIsSigner(op string, requester *forav1.Requester, signatureAgent string) error {
	host, err := signerHost(op, signatureAgent)
	if err != nil {
		return err
	}
	if verdict, _ := helpers.CheckAudience(host.String(), requester.GetDomain()); verdict != helpers.AudienceAccepted {
		return refused(op, reasonRequesterNotSigner, fmt.Errorf(
			"requester.domain %q is not %q, the host of the directory this client signs as; "+
				"a Broker refuses the request (request_auth_failure SIGNATURE_INVALID)",
			requester.GetDomain(), host))
	}
	return nil
}

// signerHost is the identity host of a client whose Signature-Agent is signatureAgent
// (WithSignatureAgent): the host of the directory's origin, read by
// wbadir.ReadKeyDirectory, the reader the signer uses, and parsed by
// helpers.HostFromOrigin, as a verifier's VerifiedRequest.SignerHost parses it, so it
// is the host an issuer or a Broker identifies the client by. An unset value names no
// directory (signature_agent_required); a value the signer would refuse is refused with
// its token (signature_agent_not_origin or signature_agent_not_key_directory), as is
// one whose host is not a bare domain (signature_agent_not_origin). Each refusal is
// local, of kind CallMalformed.
func signerHost(op, signatureAgent string) (helpers.Host, error) {
	if signatureAgent == "" {
		return helpers.Host{}, refused(op, reasonSignatureAgentRequired, fmt.Errorf(
			"%w: this client's own host is the host of the directory it signs from (see WithSignatureAgent)",
			helpers.ErrSignatureAgentRequired))
	}
	origin, err := wbadir.ReadKeyDirectory(signatureAgent)
	if err != nil {
		reason := reasonSignatureAgentNotOrigin
		if errors.Is(err, helpers.ErrSignatureAgentNotKeyDirectory) {
			reason = reasonSignatureAgentNotKeyDirectory
		}
		return helpers.Host{}, refused(op, reason, err)
	}
	host, err := helpers.HostFromOrigin(origin)
	if err != nil {
		return helpers.Host{}, refused(op, reasonSignatureAgentNotOrigin, fmt.Errorf(
			"%w: signature agent origin %q does not name a bare domain: %w",
			helpers.ErrSignatureAgentNotOrigin, origin, err))
	}
	return host, nil
}
