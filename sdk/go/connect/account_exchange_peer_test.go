//go:build peernet

package connect_test

// An account Exchange on the peer network: the origin that records the registrations and
// status reads it answers, the data schemas its manifest publishes, and a registration
// the client refuses against one of them before sending. The registration, account-status,
// taxonomy and synthesized-detail peer tests share them, so they sit in a file that
// declares no test (ADR-003 rule 5).

import (
	"context"
	"encoding/json"
	"testing"

	connectrpc "connectrpc.com/connect"
	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/peernet"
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

// schemaExchange is an Exchange whose manifest publishes schema as the data_schema of
// its account registration.
func schemaExchange(t *testing.T, sig signingFixture, origin *recordingAccount, schema string) *peernet.Peer {
	t.Helper()
	peer, _ := exchangePeerWith(t, sig, origin, func() map[string]any {
		return map[string]any{
			"account_registration": map[string]any{"data_schema": json.RawMessage(schema)},
		}
	})
	return peer
}

// refusedByTheSchema drives a pre-check refusal against schema, so the tests below
// share one arrangement and differ only in what they read off the failure.
func refusedByTheSchema(
	t *testing.T, schema string, payload map[string]any,
) (*foraconnect.CallError, *recordingAccount) {
	t.Helper()
	sig := newSigningFixture(t)
	origin := &recordingAccount{billingRef: "acct-1"}
	peer := schemaExchange(t, sig, origin, schema)
	domain := peer.Host

	client := signingClient(peer, sig)
	_, err := client.Register(context.Background(), &forav1.RegisterRequest{
		Exchange:         domain,
		RegistrationData: registrationData(t, payload),
	})

	wantCallError(t, err, foraconnect.CallMalformed)
	if origin.gotRegister != nil {
		t.Fatal("a payload refused by the local pre-check reached the wire")
	}
	return callErrorFrom(t, err), origin
}
