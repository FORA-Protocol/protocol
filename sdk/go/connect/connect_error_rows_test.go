package connect_test

// The Connect-error corpus: its path, its rows, and the projection of an error that a
// row records.

import (
	"encoding/json"
	"fmt"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const connectErrorVectorsPath = "testdata/connect-error-vectors.json"

// exchangeDomain is the service domain every vector's detail names. A stable grouping
// key for tooling, and the value the reference-implementation ADR-019 builders take first.
const exchangeDomain = "fora.v1.ExchangeService"

// connectErrorVector is one captured envelope plus what every SDK must read out of it.
type connectErrorVector struct {
	Name string `json:"name"`
	// Code is the Connect error code the server classified the failure as.
	Code string `json:"code"`
	// HTTPStatus is the status connect-go maps that code onto.
	HTTPStatus int `json:"http_status"`
	// Envelope is the response body AS SERVED, parsed back to JSON so the committed
	// bytes are stable (protojson varies its whitespace on purpose).
	Envelope any `json:"envelope"`
	// Expect is the projection every SDK must extract. A vector carrying no detail
	// leaves HasDetail false and the rest empty — "no ErrorDetail" is an answer.
	Expect connectErrorExpectation `json:"expect"`
	// PeerMessage is the peer's own sentence as the CLIENT reports it, not as the
	// envelope spells it. It is the typed detail's developer message and nothing else:
	// EMPTY when no detail is attached, even where the envelope carries a `message` of
	// its own, because that text is the transport's rather than a FORA service's —
	// connect-go writes a status line there where a fetch-based client writes nothing,
	// so filling the field from it would make its value a property of the language.
	//
	// Top-level rather than inside Expect, which projects the ErrorDetail: this is a
	// property of the CallError one tier up. The column gate reads top-level keys, so
	// placing it here is also what obliges all three replays to assert it.
	PeerMessage string `json:"peer_message"`
	// Outcome is "refused:" and what the lenient client reports for the failure
	// (CallError.ReasonOf): the typed reason when there is one, else the Connect code.
	Outcome string `json:"outcome"`
	// MalformedWhenStrict is how a client with strict decoding on reads the row: true when
	// it refuses the answer as malformed, keeping Code and reporting no detail; false
	// when it reads the row exactly as the lenient client does. It records a second reading of
	// the same answer, so the lenient client's outcome above is not its decision. Top-level for
	// the same reason as PeerMessage: it is a property of the CallError, not of the detail.
	MalformedWhenStrict bool `json:"malformed_when_strict"`
}

// connectErrorExpectation mirrors the error-detail corpus's projection so the two read
// the same way, plus the has-detail verdict the envelope adds.
type connectErrorExpectation struct {
	HasDetail  bool              `json:"has_detail"`
	Domain     string            `json:"domain"`
	Message    string            `json:"message"`
	Metadata   map[string]string `json:"metadata"`
	ReasonFrom string            `json:"reason_field"`
	ReasonEnum string            `json:"reason_enum"`
	// Detail is the whole ErrorDetail as canonical proto-JSON under the proto field
	// names, or null when the envelope carries none. The projection above names the
	// fields a caller branches on; this pins every field, so a decoder that reads the
	// reason and drops a nested member (field_errors, metadata) fails here.
	Detail any `json:"detail"`
}

// protoJSONOf renders a message as canonical proto-JSON under the proto field names,
// parsed back so the committed corpus stores it as a JSON value.
func protoJSONOf(m proto.Message) any {
	b, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(m)
	if err != nil {
		panic(fmt.Sprintf("render %T: %v", m, err))
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		panic(fmt.Sprintf("parse rendered %T: %v", m, err))
	}
	return v
}

// expectationOf renders what every SDK must read out of the envelope, DERIVED from the
// detail the server attached rather than restated — the reason is read back through the
// real helpers.Reason accessor, so the corpus cannot claim a reason Go would not report.
func expectationOf(detail *forav1.ErrorDetail) connectErrorExpectation {
	if detail == nil {
		return connectErrorExpectation{}
	}
	exp := connectErrorExpectation{
		HasDetail: true,
		Domain:    detail.GetDomain(),
		Message:   detail.GetMessage(),
		Metadata:  detail.GetMetadata(),
		Detail:    protoJSONOf(detail),
	}
	from, enum, err := vectorio.ReasonProjection(detail, helpers.Reason(detail))
	if err != nil {
		panic("expectationOf: " + err.Error())
	}
	exp.ReasonFrom, exp.ReasonEnum = from, enum
	return exp
}
