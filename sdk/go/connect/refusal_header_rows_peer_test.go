package connect_test

// The refusal-header corpus's location, its row type, and how a row is served and read:
// the emitter records what refusalHeaderOutcome and refusalHeaderKind read off
// refusalHeaderFailure, and the replay checks the committed row against the same. They
// share them, so they sit in a file that declares no test (ADR-003 rule 5).

import (
	"net/http"
	"strings"
	"testing"

	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

const refusalHeaderVectorsPath = "testdata/refusal-header-vectors.json"

// refusalHeaderVector is one answer a peer gave, and what the client's failure carries.
type refusalHeaderVector struct {
	Name string `json:"name"`
	// Leg is "rpc" for a Connect call or "content" for the delivery fetch.
	Leg string `json:"leg"`
	// Strict decodes the answer strictly (an RPC leg only): an envelope the contract
	// does not accept fails as malformed, and keeps its fields.
	Strict      bool   `json:"strict"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	Body        string `json:"body"`
	// Headers are the answer's own field lines, in order; a repeated name is a field
	// sent on several lines.
	Headers [][2]string `json:"headers"`
	// Carried maps each of the row's field names, lowercased, to the value the failure
	// carries for it, a repeated field joined with ", ". Empty when the failure carries
	// no fields at all, which a replay checks of the WHOLE set, not only the row's names.
	Carried map[string]string `json:"carried"`
	// Outcome is "refused:" and what the client reports for the failure (CallError.ReasonOf).
	Outcome string `json:"outcome"`
	// Kind is the failure's class, and empty for a 2xx answer.
	Kind string `json:"kind"`
	// Hint is helpers.ParseDiscoveryHint over the failure's own status and fields: what a
	// caller reads from an edge's 403 without touching the raw answer.
	Hint refusalHint `json:"hint"`
}

type refusalHint struct {
	ContentRules      string `json:"content_rules"`
	ContentRulesState string `json:"content_rules_state"`
	Exchange          string `json:"exchange"`
	ExchangeState     string `json:"exchange_state"`
}

// refusalHeaderFailure serves the row's answer and drives the real client at it.
func refusalHeaderFailure(t *testing.T, v refusalHeaderVector) *foraconnect.CallError {
	t.Helper()
	lines := make([]fieldLine, 0, len(v.Headers))
	for _, h := range v.Headers {
		lines = append(lines, fieldLine{h[0], h[1]})
	}
	srv := refusalAnswer(t, v.Status, v.ContentType, v.Body, lines...)
	switch v.Leg {
	case "rpc":
		var opts []foraconnect.ClientOption
		if v.Strict {
			opts = append(opts, foraconnect.WithStrictDecoding())
		}
		return callErrorFrom(t, discoverError(t.Context(), srv, opts...))
	case "content":
		_, err := newSigningFixture(t).fetchClient(srv).Fetch(t.Context(), srv.URL+"/doc?agent_id=tp")
		return callErrorFrom(t, err)
	}
	t.Fatalf("%s: unknown leg %q", v.Name, v.Leg)
	return nil
}

// refusalHeaderKind is the failure's class, and empty when the row's answer is a 2xx.
func refusalHeaderKind(v refusalHeaderVector, cerr *foraconnect.CallError) string {
	if v.Status >= http.StatusOK && v.Status < http.StatusMultipleChoices {
		return ""
	}
	return cerr.Kind.String()
}

// refusalHeaderOutcome reads what the failure carries for the row's own field names, and
// the discovery hint a caller parses from it.
func refusalHeaderOutcome(v refusalHeaderVector, cerr *foraconnect.CallError) (map[string]string, refusalHint) {
	carried := map[string]string{}
	if len(cerr.Header) > 0 {
		for _, h := range v.Headers {
			name := strings.ToLower(h[0])
			carried[name] = fieldValue(cerr.Header, name)
		}
	}
	hint := helpers.ParseDiscoveryHint(cerr.Status, cerr.Header)
	return carried, refusalHint{
		ContentRules:      hint.ContentRules,
		ContentRulesState: hint.ContentRulesState.String(),
		Exchange:          hint.Exchange,
		ExchangeState:     hint.ExchangeState.String(),
	}
}
