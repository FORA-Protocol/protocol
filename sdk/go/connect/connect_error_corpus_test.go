package connect_test

// Go replay of the Connect error-envelope corpus (connect-error-vectors.json).
//
// The corpus is the cross-language contract for reading a failure off the wire, so Go
// replays it too rather than only emitting it — a corpus its own oracle does not consume
// proves nothing about the oracle.
//
// The replay is deliberately end-to-end from BYTES: a bare HTTP server writes the
// recorded envelope verbatim, a real generated client calls it, and the error it hands
// back goes through the public ErrorDetailFrom. So this exercises connect-go's own
// envelope parsing, not a hand-rolled one — which matters, because Go reaches the detail
// through the binary `value` while Python and TypeScript reach it through the
// lowerCamelCase `debug` projection. Two different paths to the same projection is
// exactly the property the corpus exists to hold.

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	connectrpc "connectrpc.com/connect"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

func loadConnectErrorVectors(t *testing.T) []connectErrorVector {
	t.Helper()
	var doc struct {
		Vectors []connectErrorVector `json:"vectors"`
	}
	if err := vectorio.Load(connectErrorVectorsPath, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Vectors) == 0 {
		t.Fatalf("%s carries no vectors — the replay would assert nothing", connectErrorVectorsPath)
	}
	return doc.Vectors
}

func TestConnectErrorCorpusReplay(t *testing.T) {
	for _, v := range loadConnectErrorVectors(t) {
		t.Run(v.name(), func(t *testing.T) {
			err := callServing(t, v)
			if err == nil {
				t.Fatalf("envelope %q produced no error", v.Name)
			}
			detail, ok := foraconnect.ErrorDetailFrom(err)
			if ok != v.Expect.HasDetail {
				t.Fatalf("ErrorDetailFrom has-detail = %v, want %v", ok, v.Expect.HasDetail)
			}
			// BEFORE the early return, because the row that carries no detail is the one
			// this column exists for: its envelope has a `message` of its own and the
			// client must still report none.
			callErr := clientFailureServing(t, v)
			assertAnswer(t, v, callErr)
			assertStrictRead(t, v, callErr)
			if ok {
				assertDetail(t, v, detail)
			}
		})
	}
}

// assertAnswer checks what the client's own failure holds of the peer's answer.
func assertAnswer(t *testing.T, v connectErrorVector, callErr *foraconnect.CallError) {
	t.Helper()
	if got := callErr.PeerMessage; got != v.PeerMessage {
		t.Errorf("peer message = %q, want %q", got, v.PeerMessage)
	}
	// The Connect code of the peer's answer, as its own field — every row,
	// the derived ones included, because the code rides on the envelope and
	// not on the detail.
	if got := callErr.Code.String(); got != v.Code {
		t.Errorf("code = %q, want %q", got, v.Code)
	}
	// The status of the answer rides beside the code, every row, as the Python
	// and TypeScript replays assert it.
	if callErr.Status != v.HTTPStatus {
		t.Errorf("status = %d, want %d", callErr.Status, v.HTTPStatus)
	}
}

// assertDetail checks the typed detail of a row that carries one.
func assertDetail(t *testing.T, v connectErrorVector, detail *forav1.ErrorDetail) {
	t.Helper()
	if got := detail.GetDomain(); got != v.Expect.Domain {
		t.Errorf("domain = %q, want %q", got, v.Expect.Domain)
	}
	if got := detail.GetMessage(); got != v.Expect.Message {
		t.Errorf("message = %q, want %q", got, v.Expect.Message)
	}
	for k, want := range v.Expect.Metadata {
		if got := detail.GetMetadata()[k]; got != want {
			t.Errorf("metadata[%q] = %q, want %q", k, got, want)
		}
	}
	field, enum := reasonProjection(detail)
	if field != v.Expect.ReasonFrom || enum != v.Expect.ReasonEnum {
		t.Errorf("reason = (%q, %q), want (%q, %q)",
			field, enum, v.Expect.ReasonFrom, v.Expect.ReasonEnum)
	}
	// The whole detail, not only the projection: a nested member lost on the way
	// (field_errors, a metadata entry) fails here.
	if got := harness.ProtoJSONValue(detail); !reflect.DeepEqual(got, v.Expect.Detail) {
		t.Errorf("detail = %v, want %v", got, v.Expect.Detail)
	}
}

// name is the subtest name; the vector's own, so a failure names the case.
func (v connectErrorVector) name() string { return v.Name }

// reasonProjection reads the typed reason back through the real accessor, the same way
// the emitter derived what the corpus claims.
func reasonProjection(detail *forav1.ErrorDetail) (string, string) {
	return expectationOf(detail).ReasonFrom, expectationOf(detail).ReasonEnum
}

// servingEnvelope is a server that answers every request with the vector's recorded
// envelope verbatim, at its recorded status. It is closed when the test ends.
func servingEnvelope(t *testing.T, v connectErrorVector) *harness.Peer {
	t.Helper()
	body, err := json.Marshal(v.Envelope)
	if err != nil {
		t.Fatalf("re-encode envelope: %v", err)
	}
	return refusalAnswer(t, v.HTTPStatus, helpers.ContentTypeJSON, string(body))
}

// callServing serves the vector's recorded envelope verbatim and calls it with a real
// generated client, returning the error connect-go produced from those bytes.
func callServing(t *testing.T, v connectErrorVector) error {
	t.Helper()
	srv := servingEnvelope(t, v)

	// The JSON codec is pinned: the corpus records a JSON envelope, and a client left on
	// the default binary codec would ask for application/proto and never reach it.
	client := forav1connect.NewExchangeServiceClient(harness.OwnClient(t, srv.Target), srv.URL,
		connectrpc.WithProtoJSON())
	_, err := client.ExecuteTransaction(context.Background(),
		connectrpc.NewRequest(&forav1.TransactionRequest{}))
	return err
}

// assertStrictRead replays the row through a client with strict decoding on. A row the
// corpus marks malformed_when_strict is refused as CallMalformed, keeping the row's Connect
// code and reporting no detail; any other row reads exactly as the lenient client read
// it, kind, code and detail alike.
func assertStrictRead(t *testing.T, v connectErrorVector, lenient *foraconnect.CallError) {
	t.Helper()
	strict := clientFailureServing(t, v, foraconnect.WithStrictDecoding())
	if got := strict.Code.String(); got != v.Code {
		t.Errorf("strict: code = %q, want %q", got, v.Code)
	}
	if strict.Status != v.HTTPStatus {
		t.Errorf("strict: status = %d, want %d", strict.Status, v.HTTPStatus)
	}
	detail, hasDetail := foraconnect.ErrorDetailFrom(strict)
	if v.MalformedWhenStrict {
		if strict.Kind != foraconnect.CallMalformed {
			t.Errorf("strict: kind = %v, want malformed (%v)", strict.Kind, strict)
		}
		if hasDetail {
			t.Errorf("strict: a refused envelope still reports a detail: %v", detail)
		}
		return
	}
	if strict.Kind != lenient.Kind {
		t.Errorf("strict: kind = %v, want the lenient read's %v (%v)", strict.Kind, lenient.Kind, strict)
	}
	if hasDetail != v.Expect.HasDetail {
		t.Fatalf("strict: has-detail = %v, want %v", hasDetail, v.Expect.HasDetail)
	}
	if hasDetail {
		if got := harness.ProtoJSONValue(detail); !reflect.DeepEqual(got, v.Expect.Detail) {
			t.Errorf("strict: detail = %v, want %v", got, v.Expect.Detail)
		}
	}
}

// clientFailureServing serves the same recorded envelope and returns the CLIENT's own
// failure, which is where the peer's sentence and the Connect code live — one tier above the
// ErrorDetail the rest of this replay projects.
//
// The rule it pins is provenance: the field carries a message the PEER emitted and
// nothing else. A transport's synthesized text is not that. connect-go writes a status
// line where a fetch-based client writes nothing, so a client filling the field from the
// envelope would make its value a property of the language rather than of the answer —
// which is the drift a shared corpus exists to catch, and could not have caught while
// each language was faithfully reporting its own transport.
func clientFailureServing(t *testing.T, v connectErrorVector, opts ...foraconnect.ClientOption) *foraconnect.CallError {
	t.Helper()
	srv := servingEnvelope(t, v)

	return callErrorFrom(t, discoverError(context.Background(), srv, opts...))
}
