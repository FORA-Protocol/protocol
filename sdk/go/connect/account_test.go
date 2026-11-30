package connect_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/protobuf/types/known/structpb"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// registrationData builds the Struct a RegisterRequest carries.
func registrationData(t *testing.T, m map[string]any) *structpb.Struct {
	t.Helper()
	s, err := structpb.NewStruct(m)
	if err != nil {
		t.Fatalf("build registration_data: %v", err)
	}
	return s
}

// ---------------------------------------------------------------------------
// Register
// ---------------------------------------------------------------------------

// refusingRequirements is a reader that declines every read with one error, so the
// classification of that error is the only thing the test varies.
type refusingRequirements struct{ err error }

func (r refusingRequirements) ResolveRegistrationRequirements(
	_ context.Context, _ string,
) (resolvers.RegistrationRequirements, error) {
	return resolvers.RegistrationRequirements{}, r.err
}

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
			client := homeClient(sig,
				foraconnect.WithRegistrationRequirements(refusingRequirements{tc.err}),
				foraconnect.WithEndpointResolver(routed),
			)

			_, err := client.Register(context.Background(),
				&forav1.RegisterRequest{Exchange: "exchange.test"})

			var cerr *foraconnect.CallError
			if !errors.As(err, &cerr) || cerr.Kind != tc.want {
				t.Fatalf("err = %v, want kind %v", err, tc.want)
			}
			if n := routed.calls.Load(); n != 0 {
				t.Fatalf("a registration whose requirements read failed was routed %d times", n)
			}
		})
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
			client := homeClient(sig,
				foraconnect.WithRegistrationRequirements(read), foraconnect.WithEndpointResolver(read),
			)

			_, err := client.Register(context.Background(), &forav1.RegisterRequest{
				Exchange:         "exchange.test",
				RegistrationData: registrationData(t, tc.data),
			})
			var cerr *foraconnect.CallError
			if !errors.As(err, &cerr) || cerr.Kind != foraconnect.CallMalformed {
				t.Fatalf("err = %v, want a malformed CallError", err)
			}
			// A limit that exists to stop work runs before the work it would stop: no
			// manifest is read and nothing is routed.
			if n := read.calls.Load(); n != 0 {
				t.Fatalf("the requirements reader and the endpoint resolver were consulted %d times, "+
					"want 0; the bound ran after the read", n)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Both verbs
// ---------------------------------------------------------------------------

// The recipient is the caller's to set, and a request naming none — or naming
// something that is not a bare domain — is refused before anything is signed or
// sent. The shape rule is the contract's, which the routing tier's weaker
// dialability question is not a substitute for.
func TestAccountVerbs_RefuseAnUnaddressedRequest(t *testing.T) {
	sig := newSigningFixture(t)
	client := foraconnect.NewClient(
		"http://home.invalid",
		foraconnect.WithSigner(sig.signer),
		foraconnect.WithSignatureAgent("https://agent.test"),
	)

	for _, exchange := range []string{"", "https://exchange.test", "exchange.test/path", "ex_change.test"} {
		name := exchange
		if name == "" {
			name = "no recipient at all"
		}
		t.Run(name, func(t *testing.T) {
			_, err := client.Register(context.Background(),
				&forav1.RegisterRequest{Exchange: exchange})
			assertNotSent(t, err)
			_, err = client.GetAccountStatus(context.Background(),
				&forav1.GetAccountStatusRequest{Exchange: exchange})
			assertNotSent(t, err)
		})
	}
}

func assertNotSent(t *testing.T, err error) {
	t.Helper()
	var cerr *foraconnect.CallError
	if !errors.As(err, &cerr) || cerr.Kind != foraconnect.CallNotSent {
		t.Fatalf("err = %v, want CallNotSent", err)
	}
	if cerr.Status != 0 {
		t.Fatalf("a refusal that never reached the wire carries status %d", cerr.Status)
	}
}

// A nil request is a request that could not be assembled, not one the peer
// refused.
func TestAccountVerbs_RefuseANilRequest(t *testing.T) {
	client := foraconnect.NewClient("http://home.invalid")
	var cerr *foraconnect.CallError

	_, err := client.Register(context.Background(), nil)
	if !errors.As(err, &cerr) || cerr.Kind != foraconnect.CallMalformed {
		t.Fatalf("register: err = %v, want CallMalformed", err)
	}
	_, err = client.GetAccountStatus(context.Background(), nil)
	if !errors.As(err, &cerr) || cerr.Kind != foraconnect.CallMalformed {
		t.Fatalf("get account status: err = %v, want CallMalformed", err)
	}
}
