package helpers

// The wire-null corpus: its path and its row.

import (
	"encoding/json"
)

const wireNullVectorsPath = "testdata/wire-null-vectors.json"

// wireNullVector is one body a conformant peer may send, and the verdict every SDK owes it.
type wireNullVector struct {
	// Name identifies the shape under test.
	Name string `json:"name"`
	// Message is the generated type the body is parsed against — the schema/model name each
	// language looks up, not the proto path.
	Message string `json:"message"`
	// WireJSON is the body itself. Emitted through the codec's own option set, then
	// JCS-stabilized because protojson's whitespace is deliberately not deterministic and a
	// committed corpus has to be byte-exact.
	WireJSON json.RawMessage `json:"wire_json"`
	// Accepted is the oracle's verdict: whether protojson reads this body without error.
	// Always true here — a body the wire is allowed to carry is a body every SDK must read —
	// and recorded rather than assumed so a replay asserts the oracle's answer instead of
	// its own expectation.
	Accepted bool `json:"accepted"`
	// Note says what the case pins, so a failure names the rule and not just a shape.
	Note string `json:"note"`
}
