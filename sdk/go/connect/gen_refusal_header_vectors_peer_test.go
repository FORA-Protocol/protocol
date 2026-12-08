package connect_test

// Refusal-header golden-vector emitter: which failures carry the header fields of the
// answer that produced them, and what those fields read as.
//
// A peer's error answer says what it wants next in its header fields — the signature a
// verifier requires, when a draining gateway will take the call again, where a
// publisher's terms are — and all three clients carry them on their typed failure. They
// read them through three different HTTP libraries: net/http canonicalizes names and
// keeps each line of a repeated field, undici lowercases names and decodes values as
// UTF-8, httpx keeps names as sent. So what the corpus pins is the reading a caller sees:
// a field looked up by any spelling of its name, a repeated field joined with ", ", and
// the rule for when there are fields at all — an answer of status 400 or above, on both
// legs, and never a redirect, whose Location names a URL the peer chose, nor a 2xx the
// client could not read.
//
// Each row records the row's own fields only. The served answer also carries Date and
// Content-Length, which change with the run and say nothing about the rule.
//
// The failure class is recorded for every answer but a 2xx. It is what strict decoding
// changes: an envelope the contract does not accept fails as malformed under it, and
// without it takes the class its Connect code gives, a refusal for the strict row's
// unauthenticated. It is not recorded for a 2xx, because a 2xx that is not a FORA
// answer is a refusal in Go, which connect-go classifies by its content type, and
// malformed in the two JSON clients. That difference predates this corpus and is not
// what it pins.
//
// The content rows need a live delivery edge, so this emitter is a peer test: its drift
// check runs in the peer suite (scripts/peer-suites.sh go), and so does its replay,
// refusal_header_corpus_peer_test.go.
//
// Captured by driving the REAL client against each answer. It only compares; a mismatch
// leaves a .got file beside the corpus (vectorio.Check). TEST INFRASTRUCTURE.

import (
	"net/http"
	"strings"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// The answers, before the client has read them.
var refusalHeaderCases = []refusalHeaderVector{
	{
		Name: "rpc_401_accept_signature", Leg: "rpc", Status: http.StatusUnauthorized,
		ContentType: "application/json", Body: unauthenticatedEnvelope,
		Headers: [][2]string{{helpers.AcceptSignatureHeader, helpers.AcceptSignature(false)}},
	},
	{
		Name: "rpc_401_strict_envelope_malformed", Leg: "rpc", Strict: true, Status: http.StatusUnauthorized,
		ContentType: "application/json",
		Body:        `{"code":"unauthenticated","message":"the request is not signed","bogus":true}`,
		Headers:     [][2]string{{helpers.AcceptSignatureHeader, helpers.AcceptSignature(false)}},
	},
	{
		Name: "rpc_503_retry_after", Leg: "rpc", Status: http.StatusServiceUnavailable,
		ContentType: "text/plain", Body: "draining",
		Headers: [][2]string{{"Retry-After", "86400"}},
	},
	{
		Name: "rpc_400_two_field_lines", Leg: "rpc", Status: http.StatusBadRequest,
		ContentType: "application/json", Body: `{"code":"invalid_argument","message":"refused"}`,
		Headers: [][2]string{{"X-Fora-Probe", "first"}, {"X-Fora-Probe", "second"}},
	},
	{
		Name: "rpc_302_location", Leg: "rpc", Status: http.StatusFound,
		ContentType: "text/plain",
		Headers: [][2]string{
			{"Location", "https://elsewhere.test/next?token=s3cret"}, {"X-Fora-Probe", "redirect"},
		},
	},
	{
		Name: "rpc_200_not_json", Leg: "rpc", Status: http.StatusOK,
		ContentType: "text/html", Body: "<html></html>",
		Headers: [][2]string{{"X-Fora-Probe", "success"}},
	},
	{
		Name: "content_401_pop_accept_signature", Leg: "content", Status: http.StatusUnauthorized,
		ContentType: "application/json", Body: `{"error":"unauthorized","reason":"pop_sig_invalid"}`,
		Headers: [][2]string{{helpers.AcceptSignatureHeader, helpers.PoPAcceptSignature}},
	},
	{
		Name: "content_403_discovery_hint", Leg: "content", Status: http.StatusForbidden,
		ContentType: "application/json", Body: `{"error":"forbidden"}`,
		Headers: [][2]string{
			{helpers.ContentRulesHeader, "https://publisher.test/.well-known/fora.json"},
			{helpers.ExchangeHeader, "exchange.test"},
		},
	},
	{
		Name: "content_302_location", Leg: "content", Status: http.StatusFound,
		ContentType: "text/plain",
		Headers: [][2]string{
			{"Location", "https://elsewhere.test/doc?token=s3cret"}, {"X-Fora-Probe", "redirect"},
		},
	},
}

func TestPeerGenerateRefusalHeaderVectors(t *testing.T) {
	doc := map[string]any{
		"note": "Which failures carry the header fields of the answer that produced them, " +
			"captured from the real Go client: an answer of status 400 or above on either " +
			"leg, and never a redirect or a 2xx the client could not read. Each row records " +
			"its own field lines only; carried maps each lowercased name to the value read, " +
			"a repeated field joined with \", \", and is empty when no field is carried at all. " +
			"kind is the failure's class, and empty for a 2xx answer.",
		"refusals": buildRefusalHeaderVectors(t),
	}
	vectorio.Require(t, refusalHeaderVectorsPath, doc)
}

func buildRefusalHeaderVectors(t *testing.T) []refusalHeaderVector {
	t.Helper()
	out := make([]refusalHeaderVector, 0, len(refusalHeaderCases))
	for _, c := range refusalHeaderCases {
		cerr := refusalHeaderFailure(t, c)
		c.Carried, c.Hint = refusalHeaderOutcome(c, cerr)
		c.Kind = refusalHeaderKind(c, cerr)
		c.Outcome = vectorio.Outcome(cerr.ReasonOf())
		// The emitter checks the rule it records, so a corpus that broke it could not be
		// written in the first place.
		if (len(c.Carried) > 0) != (c.Status >= http.StatusBadRequest) {
			t.Fatalf("%s: status %d carries %v", c.Name, c.Status, c.Carried)
		}
		if len(c.Carried) > 0 && cerr.Status != c.Status {
			t.Fatalf("%s: carried fields beside status %d, want %d", c.Name, cerr.Status, c.Status)
		}
		for name, value := range c.Carried {
			if strings.Contains(cerr.Error(), value) {
				t.Fatalf("%s: the message renders %s: %s", c.Name, name, cerr.Error())
			}
		}
		out = append(out, c)
	}
	return out
}
