package connect

import (
	"errors"
	"net/http"
	"slices"

	connectrpc "connectrpc.com/connect"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/failure"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/wbadir"
)

// A refusal and a failure are different things, and a caller handles four
// situations differently. It cannot tell them apart from a message, so the class
// is carried as a value.
//
// The fourth is the one worth naming: WE refused to send. The routing checks that
// precede a call to an offer-derived address can decline before anything leaves
// the process, and folding that into "unreachable" — as a network timeout — hides
// the difference between "the network is bad" and "the address failed a security
// check". They call for opposite responses.

// CallErrorKind classifies why a client call did not produce an answer.
type CallErrorKind int

const (
	// CallUnknown is the zero value; it carries no classification.
	CallUnknown CallErrorKind = iota
	// CallRefused is a server that answered and said no, with a status and,
	// usually, a typed reason.
	CallRefused
	// CallUnreachable is a server that did not answer: dial failure, timeout, or
	// a redirect this SDK refused to follow.
	CallUnreachable
	// CallNotSent is THIS SDK declining to send. The address failed the
	// plain-hostname, same-host or dial-time guard, so nothing left the process
	// and no signature was exposed.
	CallNotSent
	// CallMalformed is a request that could not be built or signed faithfully.
	// Nothing left the process.
	CallMalformed
	// CallTooLarge is a response body past the configured cap.
	CallTooLarge
	// CallNotSignable is a signature or proof that could not be produced —
	// typically custody declining or timing out. Nothing left the process.
	CallNotSignable
)

var callErrorKindNames = map[CallErrorKind]string{
	CallRefused:     "refused",
	CallUnreachable: "unreachable",
	CallNotSent:     "not_sent",
	CallMalformed:   "malformed",
	CallTooLarge:    "too_large",
	CallNotSignable: "not_signable",
}

// String renders the kind for logging and for the reason a caller sees when the
// peer supplied none.
func (k CallErrorKind) String() string { return failure.Name(callErrorKindNames, k) }

// CallError is the client's typed failure for the verbs that are not plain
// Connect round trips — the ones that vet an address before sending, or that
// speak HTTP rather than an RPC.
//
// Detail carries the typed protocol reason when there is one. On an RPC path it
// is the ErrorDetail the peer emitted; on the content path it is SYNTHESIZED
// locally from the edge's refusal token, because the edge answers a small JSON
// object rather than a protobuf; and on a registration refused by the client's own
// pre-check it is synthesized from the schema failures that pre-check found, which
// are the failures the Exchange would have named had the request been sent.
// ErrorDetailFrom reads all three, so a caller branches on one vocabulary whichever
// side declined.
//
// Status, Header and Code describe the last request the call sent, so a call that an
// interceptor passed to WithInterceptors retries reports its last attempt.
type CallError struct {
	Kind CallErrorKind
	Op   string
	// Status is the HTTP status of the answer the failure is about: on an RPC leg,
	// the peer's error answer (400 or above), and on the content leg, the edge's
	// answer when it was not a success. It is 0 when no such answer arrived — a
	// local failure, a transport failure, a refused redirect, or a 2xx this client
	// could not read.
	Status int
	// Header holds the header fields of the peer's error answer, 400 or above, on
	// either leg: an Accept-Signature naming what a verifier requires, a
	// Retry-After, an edge's discovery headers (helpers.ParseDiscoveryHint reads
	// them with Status). It is nil when Status is not an error status, so a refused
	// redirect's Location never reaches a caller through it.
	//
	// The values are the peer's, unvalidated, and Error() never renders them. A
	// field sent on several lines keeps each line; strings.Join(Header.Values(name),
	// ", ") reads the combined value the Python and TypeScript clients return.
	Header http.Header
	Reason string // the peer's own refusal token when it sent one
	Detail *forav1.ErrorDetail
	// PeerMessage is the developer message the peer put on its TYPED reason, when
	// it sent one. Empty otherwise.
	//
	// It is a field rather than something to recover from Error()'s rendering
	// because a reason rendered into prose cannot be read back out without
	// parsing it, and a layer that has to do that is a layer that will get it
	// wrong. It sits BESIDE Reason rather than in it: Reason is the peer's
	// machine token, and putting prose there was a mistake this SDK has already
	// made once and reverted.
	//
	// It is deliberately NOT filled from the transport envelope when there is no
	// typed detail. An answer that did not come from a FORA service — a draining
	// load balancer, a proxy's own page — carries no message of its own, and the
	// text a transport synthesizes for it is that transport's, not the peer's:
	// connect-go writes "502 Bad Gateway" where a fetch-based client writes
	// nothing, so carrying it would make this field's value a property of the
	// language rather than of the answer. That text is still reachable through
	// the cause, where it reads as what it is.
	//
	// It is equally NOT filled from a detail this SDK BUILT ITSELF — the content
	// leg's refusal sentence, or the registration pre-check's. Those details carry
	// a typed reason, so the envelope rule above would not stop them; what stops
	// them is that the sentence around the reason is ours. A field that exists so a
	// layer can attribute prose to a remote party cannot sometimes hold our words.
	// In Go only the decode site fills this, so the rule holds structurally; the
	// two ports state it where their constructors could otherwise derive it.
	//
	// NON-AUTHORITATIVE, and the contract says so of the field it comes from.
	// Branch on Kind or on the typed reason, never on this text. It is also
	// UNBOUNDED — the contract calls it an easy existence oracle and places the
	// no-secrets duty on the server, so a consumer that renders it to a log line
	// or to an agent bounds it there, where the audience is known. This SDK does
	// not bound it, for the same reason it does not bound Detail.Message:
	// truncating a peer's only account of why a call failed is a decision that
	// belongs to whoever displays it.
	PeerMessage string
	// Code is the Connect code of the peer's answer, set only where a Connect answer
	// was decoded: an error envelope, one strict decoding refused included, or a
	// non-JSON error status classified by its code. It is zero for a local failure, a
	// transport failure where no answer arrived (a dial error, a timeout), a refused
	// redirect, and the content leg, whose refusals are edge tokens rather than
	// Connect codes. Reason carries the same code as text on an RPC path and the edge
	// token on the content path; this field holds only the Connect code, so a caller
	// can branch on it without knowing which leg failed.
	//
	// connect-go does not mark a code it derived from an HTTP status as one the
	// server sent, so "the peer answered" is recorded by the client's own transport
	// rather than read off the error.
	Code connectrpc.Code
	Err  error
}

func (e *CallError) Error() string {
	return failure.Render("connect", failure.Failure{
		Op: e.Op, Kind: e.Kind.String(), Status: e.Status, Reason: e.Reason, Err: e.Err,
	})
}

// Unwrap keeps the cause matchable, so errors.Is still reaches a custody or
// resolver sentinel after the failure has been classified here.
func (e *CallError) Unwrap() error { return e.Err }

// ReasonOf returns the peer's own token when it sent one, otherwise the failure
// class. It reads only those two; a refusal the SDK made itself, such as a deprecated
// scheme option, answers the class here (not_sent), and helpers.RefusalReason reads
// that refusal's token from the error chain.
func (e *CallError) ReasonOf() string { return failure.ReasonOr(e.Reason, e.Kind.String()) }

// notSent builds the refusal for an address that failed a routing check. It is
// its own constructor because every such refusal must state which check declined
// and must never carry a status: nothing was sent, so there is nothing to report
// a status for.
func notSent(op string, err error) *CallError {
	return &CallError{Kind: CallNotSent, Op: op, Err: err}
}

// malformed builds the refusal for a request that could not be assembled.
func malformed(op string, err error) *CallError {
	return &CallError{Kind: CallMalformed, Op: op, Err: err}
}

// notSignable builds the refusal for a signature or proof that could not be produced.
func notSignable(op string, err error) *CallError {
	return &CallError{Kind: CallNotSignable, Op: op, Err: err}
}

// isAny reports whether err matches one of the targets.
func isAny(err error, targets ...error) bool {
	return slices.ContainsFunc(targets, func(target error) bool { return errors.Is(err, target) })
}

// withAnswer records on e the status and header fields of the peer's error answer
// err came from, and reports whether there was one.
func (e *CallError) withAnswer(err error) bool {
	answered, ok := peerAnswer(err)
	if ok {
		e.Status = answered.status
		e.Header = answered.header
	}
	return ok
}

// asCallError extracts a *CallError from err's chain.
func asCallError(err error) (*CallError, bool) {
	var cerr *CallError
	if errors.As(err, &cerr) {
		return cerr, true
	}
	return nil, false
}

// sendError classifies a failure the transport returned AFTER the routing checks
// passed, so one verb answers with one error type however it failed.
//
// Without this a single method yields a *CallError when it declines to send and a
// bare transport error when the peer refuses, which makes errors.As(&CallError{})
// a coin flip on the very type callers are told to branch on.
//
// The Connect error is kept in the chain with %w, so errors.As still reaches it
// and ErrorDetailFrom still finds the typed detail the peer attached.
func sendError(op string, err error) error {
	// The client's own refusals come first: a request the signer refused to sign, and
	// an answer strict decoding refused. Both are failures this client computed, so
	// neither may be read as the peer's verdict or as a peer that did not answer.
	if local := localRefusal(op, err); local != nil {
		return local
	}
	out := &CallError{Kind: CallUnreachable, Op: op, Err: err}
	var cerr *connectrpc.Error
	if !errors.As(err, &cerr) {
		return out
	}
	// A peer that answered is a refusal, whatever it said. The distinction a caller
	// needs is "it said no" versus "it never answered", and only the first is worth
	// surfacing a reason for.
	//
	// Three codes land on the second side. Unavailable is the transport failure
	// proper. The two context codes are LOCAL outcomes wearing a Connect code:
	// connect-go stamps CodeDeadlineExceeded on a context that ran out and
	// CodeCanceled on one the caller cancelled, so neither means the peer reached a
	// verdict. Classifying a caller's own cancellation as CallRefused would tell it
	// the Exchange declined a call the Exchange may never have seen.
	switch cerr.Code() {
	case connectrpc.CodeUnavailable,
		connectrpc.CodeDeadlineExceeded,
		connectrpc.CodeCanceled:
		out.Kind = CallUnreachable
	case connectrpc.CodeResourceExhausted:
		// The read cap, seen from this side: the peer's answer was larger than the
		// client agreed to read.
		out.Kind = CallTooLarge
	default:
		out.Kind = CallRefused
	}
	out.Reason = cerr.Code().String()
	if out.withAnswer(err) {
		out.Code = cerr.Code()
	}
	if detail, ok := errorDetailFromConnect(cerr); ok {
		out.Detail = detail
		out.PeerMessage = detail.GetMessage()
	}
	return out
}

// localRefusal returns the CallError for a failure this client computed during the
// round trip — a request the signer refused to sign, a message validation refused,
// or an answer strict decoding refused — and nil for anything else. connect-go
// wraps an error a transport returns as CodeUnavailable and passes an interceptor's
// through as given, so without this the first would read as a peer that never answered
// and the second as an unclassified failure.
func localRefusal(op string, err error) *CallError {
	var invalid *invalidMessageError
	if errors.As(err, &invalid) {
		out := &CallError{Kind: CallMalformed, Op: op, Err: err}
		out.withAnswer(err)
		return out
	}
	if signingRefused(err) {
		return &CallError{Kind: CallMalformed, Op: op, Err: err}
	}
	var strict *strictDecodeError
	if errors.As(err, &strict) {
		out := &CallError{Kind: CallMalformed, Op: op, Err: strict}
		if strict.envelope {
			// The peer answered with an error envelope this client refused. Its Connect
			// code is still the peer's, so it stays readable; the detail does not, since
			// it is part of what was refused.
			out.Code = strict.code
		}
		// The status and header fields are the answer's, not the envelope's, so a
		// refused envelope keeps them as the code is kept.
		out.withAnswer(err)
		return out
	}
	return nil
}

// signingRefused reports whether err is the signer refusing the request before
// anything was sent: a refusal of the client's Signature-Agent (signatureAgentRefused),
// a window longer than the profile allows, or an unusable label or nonce. Each is a
// malformed call, never a peer that did not answer. Only those refusals count:
// another refusal the call ends in, such as the SSRF guard's, keeps its own class.
func signingRefused(err error) bool {
	return signatureAgentRefused(err) ||
		isAny(err, helpers.ErrSignatureLifetime, helpers.ErrSignatureLabel, helpers.ErrInvalidNonce)
}

// signatureAgentRefused reports whether err refuses the client's Signature-Agent: none
// configured (WithSignatureAgent), a value that names no key directory, or a request
// whose Signature-Agent cannot take another member, each matched by its error wherever
// the chain carries it. Every signed call answers it as CallMalformed, a delivery fetch
// included (Client.Fetch): the client's configuration is at fault, and nothing was sent.
func signatureAgentRefused(err error) bool {
	return wbadir.MemberRule(err) || errors.Is(err, helpers.ErrSignatureAgentRequired)
}
