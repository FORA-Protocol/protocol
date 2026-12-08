package connect_test

import (
	"context"
	"testing"

	connectrpc "connectrpc.com/connect"
	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
	"google.golang.org/protobuf/types/known/structpb"
)

// recordingAccount answers the two account RPCs and keeps what arrived, so a test
// can assert on the message that actually reached the wire rather than on the one
// the caller handed in.
type recordingAccount struct {
	forav1connect.UnimplementedExchangeServiceHandler

	gotRegister *forav1.RegisterRequest
	gotStatus   *forav1.GetAccountStatusRequest
	registers   int

	billingRef string
	active     bool
	// refuse, when set, is returned instead of an answer, so a test can drive the
	// typed-refusal path.
	refuse error
}

func (a *recordingAccount) Register(
	_ context.Context, req *connectrpc.Request[forav1.RegisterRequest],
) (*connectrpc.Response[forav1.RegisterResponse], error) {
	a.gotRegister = req.Msg
	a.registers++
	if a.refuse != nil {
		return nil, a.refuse
	}
	return connectrpc.NewResponse(&forav1.RegisterResponse{
		Ver: helpers.ProtocolVersion, BillingRef: a.billingRef, Active: a.active,
	}), nil
}

func (a *recordingAccount) GetAccountStatus(
	_ context.Context, req *connectrpc.Request[forav1.GetAccountStatusRequest],
) (*connectrpc.Response[forav1.GetAccountStatusResponse], error) {
	a.gotStatus = req.Msg
	if a.refuse != nil {
		return nil, a.refuse
	}
	return connectrpc.NewResponse(&forav1.GetAccountStatusResponse{
		Ver: helpers.ProtocolVersion, BillingRef: a.billingRef, Active: a.active,
	}), nil
}

// registrationData builds the Struct a RegisterRequest carries.
func registrationData(t *testing.T, m map[string]any) *structpb.Struct {
	t.Helper()
	s, err := structpb.NewStruct(m)
	if err != nil {
		t.Fatalf("build registration_data: %v", err)
	}
	return s
}

const digestAB = "sha256:abababababababababababababababababababababababababababababababab"

// legalEntitySchema requires one member, so a payload without it fails the
// pre-check and a payload with it passes.
const legalEntitySchema = `{"type":"object","required":["legal_entity"],` +
	`"properties":{"legal_entity":{"type":"string"}}}`

// bothShapesSchema fails two ways at once: a required member is absent, which is a
// whole-object violation the wire reports with an EMPTY path, and a member that IS
// present breaks its pattern, which is reported against its own pointer. One
// refusal carrying both is what a consumer has to render, and the empty path is the
// half that is easiest to render wrong.
const bothShapesSchema = `{"type":"object","required":["legal_entity"],` +
	`"properties":{"vat_id":{"type":"string","pattern":"^[A-Z]{2}[0-9]+$"}}}`

// refusedByTheSchema drives a pre-check refusal against schema, so the tests below
// share one arrangement and differ only in what they read off the failure.
func refusedByTheSchema(t *testing.T, schema string, payload map[string]any) *foraconnect.CallError {
	t.Helper()
	sig := newSigningFixture(t)
	origin := &recordingAccount{billingRef: "acct-1"}
	ex := exchangePublishingSchema(t, sig, origin, schema)

	client := sig.agentClient(ex.Peer)
	_, err := client.Register(context.Background(), &forav1.RegisterRequest{
		Exchange:         ex.Host,
		RegistrationData: registrationData(t, payload),
	})

	wantCallError(t, err, foraconnect.CallMalformed)
	if origin.gotRegister != nil {
		t.Fatal("a payload refused by the local pre-check reached the wire")
	}
	return callErrorFrom(t, err)
}

// refusingRequirements is a reader that declines every read with one error, so the
// classification of that error is the only thing the test varies.
type refusingRequirements struct{ err error }

func (r refusingRequirements) ResolveRegistrationRequirements(
	_ context.Context, _ string,
) (resolvers.RegistrationRequirements, error) {
	return resolvers.RegistrationRequirements{}, r.err
}

func assertNotSent(t *testing.T, err error) {
	t.Helper()
	wantCallError(t, err, foraconnect.CallNotSent)
	if cerr := callErrorFrom(t, err); cerr.Status != 0 {
		t.Fatalf("a refusal that never reached the wire carries status %d", cerr.Status)
	}
}
