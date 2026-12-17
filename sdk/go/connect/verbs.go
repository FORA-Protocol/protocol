package connect

import (
	"context"
	"errors"
	"fmt"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/nonce"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// defaultProofWindow is how long a delivery-fetch proof stays valid.
//
// Short on purpose, and deliberately NOT the signed URL's own expiry, which can
// be hours: the proof covers only the method and the URL, so for as long as the
// window is open anyone who observes the request can repeat it.
const defaultProofWindow = 30 * time.Second

// edgeErrorDomain is the ErrorDetail domain for a refusal by a delivery edge. It
// is the failing surface, not the fetched resource: the field is a stable
// grouping key for tooling, so it names the tier that refused.
//
// This is also where the naming rule for every domain this SDK writes is recorded,
// because a value that groups nothing consistently groups nothing at all. A domain
// suffixed Service names an RPC service that EXISTS in the contract — an answer
// from fora.v1.ExchangeService came from that service. A domain that is a bare noun
// names a TIER that is not a service and never appears in the descriptor: this one,
// for a delivery edge, and clientErrorDomain for a refusal the client computed
// before sending. The suffix is what tells a reader which of the two they have, so
// a conformance guard holds every committed domain to it.
const edgeErrorDomain = "fora.v1.Edge"

// ReportUsage files a usage report with the Exchange that ISSUED the offer —
// never through a Broker, and never to an address from configuration.
//
// The destination comes off the report itself: UsageReport.exchange carries the
// offer's signed exchange domain, and the endpoint is then resolved from that
// Exchange's own well-known manifest. Reading it off the message rather than
// taking it as an argument is what makes the rule structural — there is no
// parameter a configured origin could be passed as, so it cannot become the
// default by anyone's convenience. Set it from the offer being reported:
//
//	report.Exchange = verified.Offer().GetExchange()
//
// The report is cloned before ver and the idempotency key are stamped, so the
// message the caller built stays untouched — it crossed a package boundary as an
// argument, not as a buffer to fill in.
//
// The idempotency key identifies the REPORT, not the attempt. A fresh one is
// minted only when the caller supplied none — a value already on the message, or
// one pinned with WithIdempotencyKey, is left alone. That distinction matters: an
// application that mints its own key for its own dedup would otherwise have it
// silently discarded and see every retry counted as a second report.
func (c *Client) ReportUsage(
	ctx context.Context,
	report *forav1.UsageReport,
	opts ...CallOption,
) (*forav1.UsageReportResponse, error) {
	const op = "report usage"
	call := routedCall[forav1.UsageReport, forav1.UsageReportResponse]{
		verb: newVerb(op, func(sent *forav1.UsageReport) error {
			return stampEnvelope(&sent.Ver, &sent.IdempotencyKey, opts)
		}),
		send: forav1connect.ExchangeServiceClient.ReportUsage,
	}
	call.noun = "report"
	return sendRouted(ctx, c, call, report)
}

// Dispute files a dispute with the Exchange that issued the offer, over the same
// vetted routing a usage report takes.
//
// The destination comes off the request, exactly as it does for a usage report:
// DisputeRequest.exchange carries the recipient, and the endpoint is resolved
// from that Exchange's own well-known manifest. It used to be an argument here,
// because the message carried no field to read it from — an asymmetry the
// message shape forced. The field now exists, so the asymmetry would be a choice,
// and the reason it was tolerated is the reason to remove it: a parameter is
// something a configured origin can be passed as, and reading the destination off
// the signed message leaves no such seam.
//
// The dispute chain is a structural invariant: an agent must have filed a usage
// report and received a report_id before it can dispute, so req.ReportId and
// req.TransactionId both name links the Exchange already holds.
func (c *Client) Dispute(
	ctx context.Context,
	req *forav1.DisputeRequest,
	opts ...CallOption,
) (*forav1.DisputeResponse, error) {
	const op = "dispute"
	call := routedCall[forav1.DisputeRequest, forav1.DisputeResponse]{
		verb: newVerb(op, func(sent *forav1.DisputeRequest) error {
			return stampEnvelope(&sent.Ver, &sent.IdempotencyKey, opts)
		}),
		send: forav1connect.ExchangeServiceClient.DisputeTransaction,
	}
	return sendRouted(ctx, c, call, req)
}

// Fetch retrieves the content a signed delivery URL names, presenting proof of
// possession of the agent key that URL is bound to.
//
// This is the LOW-TIER fetch: follow one signed URL, present the key, return the
// bytes. It does not discover, select, buy or report — that orchestration is a
// separate, higher tier.
//
// The transport rules are the report leg's, for the same reason: the retrieval
// host is chosen by a party on the network. It dials through the SSRF guard and
// REFUSES redirects. Following one would either replay a proof bound to the old
// URL, which the edge's own check rejects, or hand a fresh proof of possession of
// the agent's key to whatever host the first hop named.
//
// A refusal from the edge arrives as a typed reason where the edge's vocabulary
// maps onto the protocol's, so ErrorDetailFrom reads a fetch failure and an RPC
// failure through the same accessor.
//
// A fetch is a GET against an already-issued URL, so there is no idempotency key
// to pin — nothing on this path mutates state. It reads no CallOption; it takes
// them only because every verb does.
//
// It refuses before anything is sent when the proof cannot be made. A client with no
// Signature-Agent, or one whose value names no key directory, is a malformed call, as
// on every signed call (WithSignatureAgent), and the error carries the helpers
// Signature-Agent error and its reason token. A client with no signer or no agent
// public key is CallNotSignable.
//
// The URL is taken as given. Verifying it is the delivery edge's job: the edge
// checks the URL signature and, where it can, the agent binding against the proof
// presented here. An edge that cannot check the binding (CloudFront with its
// pre-arranged RSA key pair) checks its own signature and treats the URL as a
// bearer token.
func (c *Client) Fetch(ctx context.Context, signedURL string, _ ...CallOption) (resolvers.Content, error) {
	const op = "fetch content"
	signer, err := c.proofSigner()
	if err != nil {
		if signatureAgentRefused(err) {
			return resolvers.Content{}, malformed(op, err)
		}
		return resolvers.Content{}, notSignable(op, err)
	}
	content, err := c.fetcher.Fetch(ctx, signedURL, signer)
	if err != nil {
		return resolvers.Content{}, fetchCallError(op, err)
	}
	return content, nil
}

// proofSigner composes the injected custody into the seam the content tier asks
// for. Both halves are required and neither can be derived from the other: the
// Signer keeps the private half, and the header presents the public one.
func (c *Client) proofSigner() (resolvers.ProofSigner, error) {
	signer := c.cfg.signer
	if signer == nil {
		return nil, errors.New(
			"no signer configured; a bound fetch proves possession of the agent key (see WithSigner)",
		)
	}
	if len(c.cfg.agentKey) == 0 {
		return nil, errors.New(
			"no agent public key configured; a bound fetch presents it alongside the proof (see WithAgentKey)",
		)
	}
	if c.cfg.signatureAgent == "" {
		return nil, fmt.Errorf(
			"%w: a bound fetch names the agent's key directory as its Signature-Agent member (see WithSignatureAgent)",
			helpers.ErrSignatureAgentRequired,
		)
	}
	window := c.cfg.proofWindow
	if window == nil {
		window = core.ClockWindow(time.Now, defaultProofWindow)
	}
	return proofSigner{signer: signer, pub: c.cfg.agentKey, window: window, directory: c.cfg.signatureAgent}, nil
}

// proofSigner mints one agent binding per fetch.
type proofSigner struct {
	signer helpers.Signer
	pub    []byte
	window core.Window
	// directory is the agent's key directory as configured; helpers.SignAgentBinding
	// writes it as the well-known URL.
	directory string
}

func (p proofSigner) SignFetch(ctx context.Context, target string) (helpers.AgentBinding, error) {
	created, expires := p.window()
	return helpers.SignAgentBinding(ctx, p.signer, p.pub, helpers.PoPOptions{
		URL: target, Created: created, Expires: expires,
		SignatureAgent: p.directory, Nonce: nonce.New(),
	})
}

// fetchCallError translates the content tier's failure into the client's own
// taxonomy, and promotes the edge's refusal token to a typed protocol reason when
// the vocabularies line up.
//
// The detail is SYNTHESIZED here rather than received: a delivery edge answers a
// small JSON object, not a protobuf. Its domain names the delivery edge as the
// failing SURFACE — a stable grouping, matching the value the cross-language
// error-detail corpus already uses for this reason block. Deliberately not the
// fetched URL: domain mirrors google.rpc.ErrorInfo.domain so generic tooling can
// group errors, and a per-URL value has unbounded cardinality and groups nothing.
//
// A proof the signer refused for the client's Signature-Agent is the one class not
// taken from fetchKinds: the content tier knows nothing of Signature-Agent and reports
// a proof it could not produce, but the client's configuration names no key directory,
// which every signed call answers as CallMalformed (signatureAgentRefused).
func fetchCallError(op string, err error) error {
	var ferr *resolvers.FetchError
	if !errors.As(err, &ferr) {
		return &CallError{Kind: CallUnknown, Op: op, Err: err}
	}
	out := &CallError{
		Kind:   fetchKinds[ferr.Failure],
		Op:     op,
		Status: ferr.Status,
		Header: ferr.Header.Clone(),
		Reason: ferr.Reason,
		Err:    err,
	}
	if ferr.Failure == resolvers.FetchNotSignable && signatureAgentRefused(err) {
		out.Kind = CallMalformed
	}
	if reason, ok := helpers.RetrievalAuthFailureReasonFromToken(ferr.Reason); ok {
		out.Detail = helpers.RetrievalAuthFailureDetail(
			edgeErrorDomain,
			fmt.Sprintf("delivery refused: %s", ferr.Reason),
			reason,
		)
	}
	return out
}

// fetchKinds maps the content tier's failure classes onto the client's. The two
// vocabularies are deliberately separate — the content tier knows nothing about
// RPCs — and this is the single place they meet.
var fetchKinds = map[resolvers.FetchFailure]CallErrorKind{
	resolvers.FetchRefused:     CallRefused,
	resolvers.FetchUnreachable: CallUnreachable,
	resolvers.FetchTooLarge:    CallTooLarge,
	resolvers.FetchNotSignable: CallNotSignable,
	resolvers.FetchMalformed:   CallMalformed,
}
