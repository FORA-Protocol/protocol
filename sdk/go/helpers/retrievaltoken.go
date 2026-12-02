package helpers

import (
	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
)

// The delivery edge answers a refused fetch with a small JSON body carrying its
// own refusal token — a string vocabulary, because the edge is a code-capable
// worker with no protobuf runtime. RetrievalAuthFailureReason is the typed
// counterpart, and fora.proto records the token each value stands for.
//
// Mapping the token back onto the enum is what lets a fetch refusal reach a
// caller through the SAME typed vocabulary an RPC refusal does, instead of a
// string the caller has to substring-match.

// retrievalAuthFailureTokens maps the edge's refusal token to its typed reason.
//
// Two tokens the edge can emit are deliberately ABSENT rather than guessed at:
//
//   - "missing_sig" is emitted by BOTH checkers — the signed-URL check (no sig
//     query parameter) and the proof check (no Signature header) — and the enum
//     has a distinct value for each. The body does not say which ran, so mapping
//     it would attribute the failure to a check that may not have fired.
//   - the edge's parse-level tokens (a malformed signature input, an unsupported
//     alg, a wrong covered set, a created too far in the future) have no enum
//     value at all.
//
// An unmapped token still reaches the caller as the raw refusal string; only the
// typed reason is withheld, which is the honest outcome when the wire cannot say
// which failure occurred.
var retrievalAuthFailureTokens = map[string]forav1.RetrievalAuthFailureReason{
	// Signed-URL checks.
	string(URLExpired):           forav1.RetrievalAuthFailureReason_RETRIEVAL_AUTH_FAILURE_REASON_URL_EXPIRED,
	string(URLMissingExpiry):     forav1.RetrievalAuthFailureReason_RETRIEVAL_AUTH_FAILURE_REASON_URL_EXPIRY_MISSING,
	string(URLSignatureMismatch): forav1.RetrievalAuthFailureReason_RETRIEVAL_AUTH_FAILURE_REASON_URL_SIGNATURE_MISMATCH,
	// Proof-of-possession checks.
	string(PoPMissingAgentKey):    forav1.RetrievalAuthFailureReason_RETRIEVAL_AUTH_FAILURE_REASON_AGENT_KEY_MISSING,
	string(PoPKeyIDMismatch):      forav1.RetrievalAuthFailureReason_RETRIEVAL_AUTH_FAILURE_REASON_KEYID_MISMATCH,
	string(PoPThumbprintMismatch): forav1.RetrievalAuthFailureReason_RETRIEVAL_AUTH_FAILURE_REASON_THUMBPRINT_MISMATCH,
	string(PoPMissingCreated):     forav1.RetrievalAuthFailureReason_RETRIEVAL_AUTH_FAILURE_REASON_PROOF_CREATED_MISSING,
	string(PoPMissingExpires):     forav1.RetrievalAuthFailureReason_RETRIEVAL_AUTH_FAILURE_REASON_PROOF_EXPIRY_MISSING,
	string(PoPExpired):            forav1.RetrievalAuthFailureReason_RETRIEVAL_AUTH_FAILURE_REASON_PROOF_EXPIRED,
	string(PoPSignatureInvalid):   forav1.RetrievalAuthFailureReason_RETRIEVAL_AUTH_FAILURE_REASON_PROOF_SIGNATURE_INVALID,
}

// RetrievalAuthFailureReasonFromToken resolves a delivery edge's refusal token to
// its typed RetrievalAuthFailureReason. The second result is false for a token
// this SDK does not recognise or cannot attribute unambiguously — the caller then
// falls back to its own failure class, which it owns, rather than promoting a
// value the edge did not actually state.
//
// Fail-closed by construction: the token arrives in a body written by the host
// the fetch just went to, so an unrecognised value is never surfaced as a typed
// protocol reason.
func RetrievalAuthFailureReasonFromToken(token string) (forav1.RetrievalAuthFailureReason, bool) {
	reason, ok := retrievalAuthFailureTokens[token]
	return reason, ok
}
