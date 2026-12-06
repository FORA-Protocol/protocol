package connect_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	connectrpc "connectrpc.com/connect"
	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	"github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

// errorCase is one server-side failure to capture.
type errorCase struct {
	name   string
	code   connectrpc.Code
	msg    string
	detail *forav1.ErrorDetail
	// strictMalformed is the row's strict_malformed column.
	strictMalformed bool
}

// captureEnvelope runs one failure through a real generated handler over HTTP and
// returns the status and the response body, parsed back to JSON.
//
// Parsed back rather than kept as bytes for two reasons: protojson varies its
// whitespace deliberately, and the committed corpus is byte-compared. Re-encoding
// through encoding/json (which sorts object keys) makes the file stable while leaving
// the KEYS — the whole point of this corpus — exactly as connect-go spelled them.
func captureEnvelope(t *testing.T, c errorCase) (status int, envelope any, peerMessage, reason string) {
	t.Helper()
	// The FORA JSON codec is registered so the capture is the shape a FORA deployment
	// actually serves. It changes response BODIES to snake_case and leaves the error
	// envelope alone, which is the asymmetry this corpus exists to record.
	path, handler := forav1connect.NewExchangeServiceHandler(
		&failingExchange{c: c},
		connectrpc.WithCodec(connectserver.EmitUnpopulatedJSONCodec()),
	)
	mux := http.NewServeMux()
	mux.Handle(path, handler)
	srv := harness.NewPeer(t, harness.Serving(mux))

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		srv.URL+"/fora.v1.ExchangeService/ExecuteTransaction", strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", helpers.ContentTypeJSON)
	req.Header.Set(helpers.ConnectProtocolVersionHeader, helpers.ConnectProtocolVersion)
	resp, err := harness.OwnClient(t, srv.Target).Do(req)
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatalf("parse envelope %q: %v", body, err)
	}

	// The peer's sentence, CAPTURED FROM THE REAL CLIENT against this same handler
	// rather than derived from the detail the server attached. Derived, the column would
	// restate `expect.message` on every row and assert nothing; captured, it records
	// what a caller actually reads — including on the row where the envelope carries a
	// message and the client reports none.
	derr := discoverError(context.Background(), srv)
	cerr := callErrorFrom(t, derr)
	return resp.StatusCode, envelope, cerr.PeerMessage, cerr.ReasonOf()
}

// failingExchange answers ExecuteTransaction with one classified failure.
type failingExchange struct {
	forav1connect.UnimplementedExchangeServiceHandler
	c errorCase
}

func (f *failingExchange) ExecuteTransaction(
	context.Context, *connectrpc.Request[forav1.TransactionRequest],
) (*connectrpc.Response[forav1.TransactionResponse], error) {
	return nil, f.failure()
}

// DiscoverResources answers the same classified failure, so the peer message can be
// captured from a real client verb against this same handler.
func (f *failingExchange) DiscoverResources(
	context.Context, *connectrpc.Request[forav1.ResourceQuery],
) (*connectrpc.Response[forav1.ResourceResponse], error) {
	return nil, f.failure()
}

// failure is the case's classified failure, with its detail attached when it has one.
func (f *failingExchange) failure() error {
	cerr := connectrpc.NewError(f.c.code, errStatic(f.c.msg))
	if f.c.detail == nil {
		return cerr
	}
	return connectserver.AttachDetail(cerr, f.c.detail)
}

// errStatic is a fixed error value, so the envelope's `message` is the case's own text
// and carries nothing incidental (a wrapped path, an address) that would vary per run.
type errStatic string

func (e errStatic) Error() string { return string(e) }
