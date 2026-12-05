package connect_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	connectrpc "connectrpc.com/connect"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	foraserver "github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// ---------------------------------------------------------------------------
// Register
// ---------------------------------------------------------------------------

// unconsulted is an endpoint resolver and a requirements reader that counts every
// time it is consulted and answers nothing. A registration refused before it is
// routed never consults the first, and one refused before its requirements are read
// never consults the second, so a count above zero names a refusal that ran too late.
type unconsulted struct{ calls *atomic.Int64 }

func (u unconsulted) ResolveEndpoint(context.Context, string) (string, error) {
	u.calls.Add(1)
	return "", errors.New("unconsulted: no endpoint")
}

func (u unconsulted) ResolveRegistrationRequirements(
	context.Context, string,
) (resolvers.RegistrationRequirements, error) {
	u.calls.Add(1)
	return resolvers.RegistrationRequirements{}, errors.New("unconsulted: no requirements")
}

// The whole first-registration path: the request is signed, `ver` is stamped, the
// caller's recipient survives, and terms_digest is echoed from the manifest the
// Exchange served on THIS call.
func TestRegister_EchoesTheFreshlyFetchedTermsDigest(t *testing.T) {
	sig := newSigningFixture(t)
	origin := &recordingAccount{billingRef: "acct-1", active: true}
	digest := digestAB
	ex := selfAdvertisingExchangeWith(t, sig, origin, func() map[string]any {
		return map[string]any{"terms_digest": digest}
	})

	client := sig.agentClient(ex.Peer)

	req := &forav1.RegisterRequest{
		Exchange:         ex.Host,
		RegistrationData: registrationData(t, map[string]any{"legal_entity": "Thistlecomb"}),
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
	if got := origin.gotRegister.GetExchange(); got != ex.Host {
		t.Fatalf("exchange = %q, want the caller's %q", got, ex.Host)
	}
	// The caller's message crossed a package boundary as an argument, not as a
	// buffer to fill in.
	if req.TermsDigest != nil {
		t.Fatalf("the caller's request was modified: terms_digest = %q", *req.TermsDigest)
	}
}

// A caller that sets the digest is managing its own requirements: its value is
// sent unchanged and no requirements read happens at all.
func TestRegister_ACallerSuppliedDigestSuppressesTheRead(t *testing.T) {
	sig := newSigningFixture(t)
	origin := &recordingAccount{billingRef: "acct-1"}
	ex := selfAdvertisingExchangeWith(t, sig, origin, func() map[string]any {
		return map[string]any{"terms_digest": digestAB}
	})

	client := sig.agentClient(ex.Peer)

	mine := "sha256:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
	if _, err := client.Register(context.Background(), &forav1.RegisterRequest{
		Exchange:    ex.Host,
		TermsDigest: &mine,
	}); err != nil {
		t.Fatalf("register: %v", err)
	}
	if got := origin.gotRegister.GetTermsDigest(); got != mine {
		t.Fatalf("terms_digest = %q, want the caller's %q", got, mine)
	}
	// One manifest fetch, for the endpoint. The requirements read did not happen.
	if n := ex.ManifestHits(); n != 1 {
		t.Fatalf("manifest fetches = %d, want 1 (endpoint only)", n)
	}
}

// An Exchange publishing no digest is the ordinary pass-through case: the field
// stays absent rather than becoming an empty string, which is a different request.
func TestRegister_NoPublishedDigestLeavesTheFieldAbsent(t *testing.T) {
	sig := newSigningFixture(t)
	origin := &recordingAccount{billingRef: "acct-1"}
	ex := selfAdvertisingExchange(t, sig, origin)

	client := sig.agentClient(ex.Peer)

	if _, err := client.Register(context.Background(), &forav1.RegisterRequest{
		Exchange: ex.Host,
	}); err != nil {
		t.Fatalf("register: %v", err)
	}
	if origin.gotRegister.TermsDigest != nil {
		t.Fatalf("terms_digest = %q, want absent", *origin.gotRegister.TermsDigest)
	}
}

// The published schema is the client's pre-check, and it runs before signing: a
// payload the Exchange would refuse never reaches the wire.
func TestRegister_PreChecksThePublishedSchema(t *testing.T) {
	sig := newSigningFixture(t)
	origin := &recordingAccount{billingRef: "acct-1"}
	ex := exchangePublishingSchema(t, sig, origin, legalEntitySchema)

	client := sig.agentClient(ex.Peer)

	_, err := client.Register(context.Background(), &forav1.RegisterRequest{
		Exchange:         ex.Host,
		RegistrationData: registrationData(t, map[string]any{"trading_name": "Thistlecomb"}),
	})
	wantCallError(t, err, foraconnect.CallMalformed)
	if cerr := callErrorFrom(t, err); !strings.Contains(cerr.Error(), "legal_entity") {
		t.Fatalf("refusal does not name the offending member: %v", cerr)
	}
	if origin.gotRegister != nil {
		t.Fatal("a payload refused by the local pre-check reached the wire")
	}

	// The conforming payload goes through against the same schema.
	if _, err := client.Register(context.Background(), &forav1.RegisterRequest{
		Exchange:         ex.Host,
		RegistrationData: registrationData(t, map[string]any{"legal_entity": "Thistlecomb"}),
	}); err != nil {
		t.Fatalf("conforming payload refused: %v", err)
	}
}

// What the pre-check computed is what the caller gets. An Exchange attaches this
// same list, from this same validator, when it refuses the same payload — so a
// consumer that renders one refusal renders both, and nothing has to parse the
// members back out of a sentence.
func TestRegister_PreCheckRefusalCarriesItsFieldErrors(t *testing.T) {
	cerr := refusedByTheSchema(t, bothShapesSchema, map[string]any{"vat_id": "de1"})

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
	fieldErrors := detail.GetRegistrationFailure().GetFieldErrors()
	paths := make([]string, 0, len(fieldErrors))
	for _, f := range fieldErrors {
		paths = append(paths, f.GetPath())
	}
	if got, want := strings.Join(paths, ","), ",/vat_id"; got != want {
		t.Fatalf("field-error paths = %q, want %q", got, want)
	}
}

// An empty path addresses the whole object, which is how a missing required member
// is reported. Rendering a bare ": ..." there would read as a member with no name.
func TestRegister_ARootViolationRendersWithNoMemberName(t *testing.T) {
	cerr := refusedByTheSchema(t, bothShapesSchema, map[string]any{"vat_id": "de1"})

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

// A failed READ is classified the way the routing tier classifies its own: a value
// this deployment or the Exchange refused is FINAL, anything else is a transport
// failure worth retrying. Without the split a caller retries a refusal forever.
//
// The SDK's own reader reaches the last three itself — the middle two for the
// document it was handed, and ErrManifestUnusable for a version it cannot classify
// — and only the host refusal is normally out of reach, because the verb's own
// recipient check runs that rule first. An INJECTED reader can reach all four, which
// is the case this classification exists for, and driving them through one is what
// makes each arm exercised rather than merely present.
func TestRegister_ClassifiesARefusedRequirementsRead(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want foraconnect.CallErrorKind
	}{
		{"not a host", fmt.Errorf("%w: %q is not a bare domain",
			helpers.ErrInvalidHost, "exchange.test/path"), foraconnect.CallNotSent},
		{"this deployment refused the host", fmt.Errorf("%w: blocked",
			resolvers.ErrExchangeNotPermitted), foraconnect.CallNotSent},
		{"the document is not an Exchange's", fmt.Errorf("%w: wrong role",
			resolvers.ErrManifestNotExchange), foraconnect.CallNotSent},
		// The SDK's own reader answers exactly this for a version it cannot classify,
		// and a stricter one reaches the same word for the rest of a document it
		// refuses. One arm, both callers.
		{
			"the document cannot be read for what a registration owes",
			fmt.Errorf("%w: ver 2.0", resolvers.ErrManifestUnusable), foraconnect.CallNotSent,
		},
		{
			"the read never completed", errors.New("connection reset"),
			foraconnect.CallUnreachable,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sig := newSigningFixture(t)
			routed := unconsulted{calls: &atomic.Int64{}}
			client := sig.undialledClient(
				foraconnect.WithRegistrationRequirements(refusingRequirements{tc.err}),
				foraconnect.WithEndpointResolver(routed),
			)

			_, err := client.Register(context.Background(),
				&forav1.RegisterRequest{Exchange: "exchange.test"})

			wantCallError(t, err, tc.want)
			if n := routed.calls.Load(); n != 0 {
				t.Fatalf("a registration whose requirements read failed was routed %d times", n)
			}
		})
	}
}

// A schema this SDK refuses must not become a local veto. Refusing here would turn
// a rule about reading a third party's document into a denial of service against
// the caller's own user, so the request is sent and the Exchange decides.
func TestRegister_AnUnusableSchemaDoesNotBlockTheSend(t *testing.T) {
	sig := newSigningFixture(t)
	origin := &recordingAccount{billingRef: "acct-1"}
	ex := exchangePublishingSchema(
		t,
		sig,
		origin,
		`{"$schema":"https://json-schema.org/draft/2019-09/schema","type":"object"}`,
	)

	client := sig.agentClient(ex.Peer)

	if _, err := client.Register(context.Background(), &forav1.RegisterRequest{
		Exchange:         ex.Host,
		RegistrationData: registrationData(t, map[string]any{"anything": "goes"}),
	}); err != nil {
		t.Fatalf("an unusable published schema blocked the send: %v", err)
	}
	if origin.gotRegister == nil {
		t.Fatal("the request never reached the Exchange")
	}
}

// The four bounds on registration_data are checked before anything is signed, and
// a breach is a MALFORMED request rather than a schema failure.
func TestRegister_RefusesAnOutOfBoundsPayloadBeforeSigning(t *testing.T) {
	sig := newSigningFixture(t)

	tooManyMembers := map[string]any{}
	for i := 0; i <= helpers.MaxRegistrationDataMembers; i++ {
		tooManyMembers[string(rune('a'+i%26))+strings.Repeat("x", i)] = "v"
	}
	// One container per level, past the depth cap.
	deep := map[string]any{"leaf": "v"}
	for i := 0; i < helpers.MaxRegistrationDataDepth+2; i++ {
		deep = map[string]any{"n": deep}
	}

	for _, tc := range []struct {
		name string
		data map[string]any
	}{
		{"too many top-level members", tooManyMembers},
		{"nested past the depth cap", deep},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read := unconsulted{calls: &atomic.Int64{}}
			client := sig.undialledClient(
				foraconnect.WithRegistrationRequirements(read), foraconnect.WithEndpointResolver(read),
			)

			_, err := client.Register(context.Background(), &forav1.RegisterRequest{
				Exchange:         "exchange.test",
				RegistrationData: registrationData(t, tc.data),
			})
			wantCallError(t, err, foraconnect.CallMalformed)
			// A limit that exists to stop work runs before the work it would stop: no
			// manifest is read and nothing is routed.
			if n := read.calls.Load(); n != 0 {
				t.Fatalf("the requirements reader and the endpoint resolver were consulted %d times, "+
					"want 0; the bound ran after the read", n)
			}
		})
	}
}

// A repeat registration is answered from the stored record and returns the same
// account handle. The client neither mints nor stamps an idempotency key, because
// the message carries none.
func TestRegister_ARepeatReturnsTheSameHandle(t *testing.T) {
	sig := newSigningFixture(t)
	origin := &recordingAccount{billingRef: "acct-1", active: true}
	ex := selfAdvertisingExchange(t, sig, origin)

	client := sig.agentClient(ex.Peer)

	first, err := client.Register(context.Background(), &forav1.RegisterRequest{Exchange: ex.Host})
	if err != nil {
		t.Fatalf("first register: %v", err)
	}
	second, err := client.Register(context.Background(), &forav1.RegisterRequest{Exchange: ex.Host})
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
func TestRegister_TypedRefusalIsReadableThroughErrorDetailFrom(t *testing.T) {
	sig := newSigningFixture(t)
	detail := helpers.RegistrationFailureDetail(
		"fora.v1.ExchangeService", "terms have moved",
		forav1.RegistrationFailureReason_REGISTRATION_FAILURE_REASON_TERMS_DIGEST_STALE)
	refusal := foraserver.AttachDetail(
		connectrpc.NewError(connectrpc.CodeFailedPrecondition, errors.New("stale terms")), detail)

	origin := &recordingAccount{refuse: refusal}
	ex := selfAdvertisingExchange(t, sig, origin)

	client := sig.agentClient(ex.Peer)

	_, err := client.Register(context.Background(), &forav1.RegisterRequest{Exchange: ex.Host})
	got, ok := foraconnect.ErrorDetailFrom(err)
	if !ok {
		t.Fatalf("no typed detail on %v", err)
	}
	if got.GetRegistrationFailure().GetReason() !=
		forav1.RegistrationFailureReason_REGISTRATION_FAILURE_REASON_TERMS_DIGEST_STALE {
		t.Fatalf("reason = %v", got.GetRegistrationFailure().GetReason())
	}
}
