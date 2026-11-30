//go:build peernet

package connect_test

// The registration verb against a live Exchange on the peer network: the manifest the
// client reads its requirements from and the RPC it then sends both come from the peer.

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"

	connectrpc "connectrpc.com/connect"

	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	foraserver "github.com/FORA-Protocol/protocol/sdk/go/connectserver"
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

// The whole first-registration path: the request is signed, `ver` is stamped, the
// caller's recipient survives, and terms_digest is echoed from the manifest the
// Exchange served on THIS call.
func TestPeerRegister_EchoesTheFreshlyFetchedTermsDigest(t *testing.T) {
	sig := newSigningFixture(t)
	origin := &recordingAccount{billingRef: "acct-1", active: true}
	digest := digestAB
	peer, _ := exchangePeerWith(t, sig, origin, func() map[string]any {
		return map[string]any{"terms_digest": digest}
	})
	domain := peer.Host

	client := signingClient(peer, sig)

	req := &forav1.RegisterRequest{
		Exchange:         domain,
		RegistrationData: registrationData(t, map[string]any{"legal_entity": "Acme"}),
	}
	resp, err := client.Register(context.Background(), req)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if resp.GetBillingRef() != "acct-1" || !resp.GetActive() {
		t.Fatalf("response = %v", resp)
	}
	if got := origin.gotRegister.GetTermsDigest(); got != digest {
		t.Fatalf("terms_digest on the wire = %q, want the manifest's %q", got, digest)
	}
	if got := origin.gotRegister.GetVer(); got != helpers.ProtocolVersion {
		t.Fatalf("ver = %q, want %q", got, helpers.ProtocolVersion)
	}
	if got := origin.gotRegister.GetExchange(); got != domain {
		t.Fatalf("exchange = %q, want the caller's %q", got, domain)
	}
	// The caller's message crossed a package boundary as an argument, not as a
	// buffer to fill in.
	if req.TermsDigest != nil {
		t.Fatalf("the caller's request was modified: terms_digest = %q", *req.TermsDigest)
	}
}

// A caller that sets the digest is managing its own requirements: its value is
// sent unchanged and no requirements read happens at all.
func TestPeerRegister_ACallerSuppliedDigestSuppressesTheRead(t *testing.T) {
	sig := newSigningFixture(t)
	origin := &recordingAccount{billingRef: "acct-1"}
	peer, wkHits := exchangePeerWith(t, sig, origin, func() map[string]any {
		return map[string]any{"terms_digest": digestAB}
	})
	domain := peer.Host

	client := signingClient(peer, sig)

	mine := "sha256:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
	if _, err := client.Register(context.Background(), &forav1.RegisterRequest{
		Exchange:    domain,
		TermsDigest: &mine,
	}); err != nil {
		t.Fatalf("register: %v", err)
	}
	if got := origin.gotRegister.GetTermsDigest(); got != mine {
		t.Fatalf("terms_digest = %q, want the caller's %q", got, mine)
	}
	// One manifest fetch, for the endpoint. The requirements read did not happen.
	if n := wkHits.Load(); n != 1 {
		t.Fatalf("manifest fetches = %d, want 1 (endpoint only)", n)
	}
}

// An Exchange publishing no digest is the ordinary pass-through case: the field
// stays absent rather than becoming an empty string, which is a different request.
func TestPeerRegister_NoPublishedDigestLeavesTheFieldAbsent(t *testing.T) {
	sig := newSigningFixture(t)
	origin := &recordingAccount{billingRef: "acct-1"}
	peer, _ := exchangePeer(t, sig, origin)
	domain := peer.Host

	client := signingClient(peer, sig)

	if _, err := client.Register(context.Background(), &forav1.RegisterRequest{
		Exchange: domain,
	}); err != nil {
		t.Fatalf("register: %v", err)
	}
	if origin.gotRegister.TermsDigest != nil {
		t.Fatalf("terms_digest = %q, want absent", *origin.gotRegister.TermsDigest)
	}
}

// The published schema is the client's pre-check, and it runs before signing: a
// payload the Exchange would refuse never reaches the wire.
func TestPeerRegister_PreChecksThePublishedSchema(t *testing.T) {
	sig := newSigningFixture(t)
	origin := &recordingAccount{billingRef: "acct-1"}
	peer := schemaExchange(t, sig, origin, legalEntitySchema)
	domain := peer.Host

	client := signingClient(peer, sig)

	_, err := client.Register(context.Background(), &forav1.RegisterRequest{
		Exchange:         domain,
		RegistrationData: registrationData(t, map[string]any{"trading_name": "Acme"}),
	})
	var cerr *foraconnect.CallError
	if !errors.As(err, &cerr) || cerr.Kind != foraconnect.CallMalformed {
		t.Fatalf("err = %v, want a malformed CallError", err)
	}
	if !strings.Contains(cerr.Error(), "legal_entity") {
		t.Fatalf("refusal does not name the offending member: %v", cerr)
	}
	if origin.gotRegister != nil {
		t.Fatal("a payload refused by the local pre-check reached the wire")
	}

	// The conforming payload goes through against the same schema.
	if _, err := client.Register(context.Background(), &forav1.RegisterRequest{
		Exchange:         domain,
		RegistrationData: registrationData(t, map[string]any{"legal_entity": "Acme"}),
	}); err != nil {
		t.Fatalf("conforming payload refused: %v", err)
	}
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

	var cerr *foraconnect.CallError
	if !errors.As(err, &cerr) || cerr.Kind != foraconnect.CallMalformed {
		t.Fatalf("err = %v, want a malformed CallError", err)
	}
	if origin.gotRegister != nil {
		t.Fatal("a payload refused by the local pre-check reached the wire")
	}
	return cerr, origin
}

// What the pre-check computed is what the caller gets. An Exchange attaches this
// same list, from this same validator, when it refuses the same payload — so a
// consumer that renders one refusal renders both, and nothing has to parse the
// members back out of a sentence.
func TestPeerRegister_PreCheckRefusalCarriesItsFieldErrors(t *testing.T) {
	cerr, _ := refusedByTheSchema(t, bothShapesSchema, map[string]any{"vat_id": "de1"})

	detail, ok := foraconnect.ErrorDetailFrom(cerr)
	if !ok {
		t.Fatalf("the pre-check refusal carries no typed detail: %v", cerr)
	}
	if got := detail.GetRegistrationFailure().GetReason(); got !=
		forav1.RegistrationFailureReason_REGISTRATION_FAILURE_REASON_INVALID_REGISTRATION_DATA {
		t.Fatalf("reason = %v, want INVALID_REGISTRATION_DATA", got)
	}

	// The PATHS are what this asserts, never the constraint prose beside them: that
	// text comes from each language's validator library, and the contract calls it
	// non-authoritative for exactly that reason.
	var paths []string
	for _, f := range detail.GetRegistrationFailure().GetFieldErrors() {
		paths = append(paths, f.GetPath())
	}
	if got, want := strings.Join(paths, ","), ",/vat_id"; got != want {
		t.Fatalf("field-error paths = %q, want %q", got, want)
	}
}

// An empty path addresses the whole object, which is how a missing required member
// is reported. Rendering a bare ": ..." there would read as a member with no name.
func TestPeerRegister_ARootViolationRendersWithNoMemberName(t *testing.T) {
	cerr, _ := refusedByTheSchema(t, bothShapesSchema, map[string]any{"vat_id": "de1"})

	msg := cerr.Error()
	if strings.Contains(msg, "publishes: : ") {
		t.Fatalf("a whole-object violation rendered as a member with no name: %v", msg)
	}
	// The member that HAS a name still carries it, so the fix did not drop the
	// separator everywhere.
	if !strings.Contains(msg, "/vat_id: ") {
		t.Fatalf("refusal does not address the offending member: %v", msg)
	}
}

// A schema this SDK refuses must not become a local veto. Refusing here would turn
// a rule about reading a third party's document into a denial of service against
// the caller's own user, so the request is sent and the Exchange decides.
func TestPeerRegister_AnUnusableSchemaDoesNotBlockTheSend(t *testing.T) {
	sig := newSigningFixture(t)
	origin := &recordingAccount{billingRef: "acct-1"}
	peer := schemaExchange(t, sig, origin, `{"$schema":"https://json-schema.org/draft/2019-09/schema","type":"object"}`)
	domain := peer.Host

	client := signingClient(peer, sig)

	if _, err := client.Register(context.Background(), &forav1.RegisterRequest{
		Exchange:         domain,
		RegistrationData: registrationData(t, map[string]any{"anything": "goes"}),
	}); err != nil {
		t.Fatalf("an unusable published schema blocked the send: %v", err)
	}
	if origin.gotRegister == nil {
		t.Fatal("the request never reached the Exchange")
	}
}

// A repeat registration is answered from the stored record and returns the same
// account handle. The client neither mints nor stamps an idempotency key, because
// the message carries none.
func TestPeerRegister_ARepeatReturnsTheSameHandle(t *testing.T) {
	sig := newSigningFixture(t)
	origin := &recordingAccount{billingRef: "acct-1", active: true}
	peer, _ := exchangePeer(t, sig, origin)
	domain := peer.Host

	client := signingClient(peer, sig)

	first, err := client.Register(context.Background(), &forav1.RegisterRequest{Exchange: domain})
	if err != nil {
		t.Fatalf("first register: %v", err)
	}
	second, err := client.Register(context.Background(), &forav1.RegisterRequest{Exchange: domain})
	if err != nil {
		t.Fatalf("repeat register: %v", err)
	}
	if first.GetBillingRef() != second.GetBillingRef() {
		t.Fatalf("repeat returned %q, want %q", second.GetBillingRef(), first.GetBillingRef())
	}
	if origin.registers != 2 {
		t.Fatalf("Exchange saw %d registrations, want 2", origin.registers)
	}
}

// A refused registration travels as a non-OK call carrying a typed reason, and the
// caller reads it through the same accessor every other verb uses.
func TestPeerRegister_TypedRefusalIsReadableThroughErrorDetailFrom(t *testing.T) {
	sig := newSigningFixture(t)
	detail := helpers.RegistrationFailureDetail(
		"fora.v1.ExchangeService", "terms have moved",
		forav1.RegistrationFailureReason_REGISTRATION_FAILURE_REASON_TERMS_DIGEST_STALE)
	refusal := foraserver.AttachDetail(
		connectrpc.NewError(connectrpc.CodeFailedPrecondition, errors.New("stale terms")), detail)

	origin := &recordingAccount{refuse: refusal}
	peer, _ := exchangePeer(t, sig, origin)
	domain := peer.Host

	client := signingClient(peer, sig)

	_, err := client.Register(context.Background(), &forav1.RegisterRequest{Exchange: domain})
	got, ok := foraconnect.ErrorDetailFrom(err)
	if !ok {
		t.Fatalf("no typed detail on %v", err)
	}
	if got.GetRegistrationFailure().GetReason() !=
		forav1.RegistrationFailureReason_REGISTRATION_FAILURE_REASON_TERMS_DIGEST_STALE {
		t.Fatalf("reason = %v", got.GetRegistrationFailure().GetReason())
	}
}
