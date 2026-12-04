package connect_test

// A refusal carries the status and header fields of the answer that refused, and
// only a refusal does. An error answer, 400 or above, puts both on the CallError on
// every RPC face and on the delivery fetch; a redirect, a 2xx the client could not
// read, and a failure where nothing answered carry neither. The redirect is the case
// the rule exists for: its Location names a URL the peer chose, so a refused redirect
// must not hand its target back through the header fields.
//
// Every case runs the real client against a real HTTP answer.

import (
	"context"
	"net/http"
	"strings"
	"testing"

	connectrpc "connectrpc.com/connect"

	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// assertFieldsNotRendered fails when a carried value appears in the error's message.
// The values are the peer's, so a log line must never repeat them.
func assertFieldsNotRendered(t *testing.T, cerr *foraconnect.CallError) {
	t.Helper()
	for name, values := range cerr.Header {
		for _, value := range values {
			if strings.Contains(cerr.Error(), value) {
				t.Errorf("the message renders the %s value %q: %s", name, value, cerr.Error())
			}
		}
	}
}

// headerProbe is a value no message carries by accident, so its absence from
// Error() is evidence rather than luck.
const headerProbe = "probe-6c1f0e"

// wantSignatureAsked fails the test unless err is a CallError of a 401 answer
// carrying the Accept-Signature a request verifier writes.
func wantSignatureAsked(t *testing.T, err error) {
	t.Helper()
	cerr := callErrorFrom(t, err)
	if cerr.Status != http.StatusUnauthorized {
		t.Errorf("Status = %d, want 401: %v", cerr.Status, cerr)
	}
	if got := fieldValue(cerr.Header, helpers.AcceptSignatureHeader); got != helpers.AcceptSignature(false) {
		t.Errorf("Accept-Signature = %q, want %q", got, helpers.AcceptSignature(false))
	}
}

// unauthenticated is the 401 envelope refusal that names what the verifier requires.
var unauthenticated = refusal{
	http.StatusUnauthorized, "application/json", unauthenticatedEnvelope, []fieldLine{acceptSignatureLine},
}

func TestARefusalCarriesItsStatusAndHeaderFields(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		refusal
		kind foraconnect.CallErrorKind
		want map[string]string
	}{
		{
			name:    "an envelope refusal names what the verifier requires",
			refusal: unauthenticated,
			kind:    foraconnect.CallRefused,
			want:    map[string]string{helpers.AcceptSignatureHeader: helpers.AcceptSignature(false)},
		},
		{
			name: "a draining gateway says when to come back",
			refusal: refusal{
				status: http.StatusServiceUnavailable, contentType: "text/plain", body: "draining",
				lines: []fieldLine{{"Retry-After", "86400"}},
			},
			kind: foraconnect.CallUnreachable,
			want: map[string]string{"Retry-After": "86400"},
		},
		{
			name: "a field sent on two lines keeps both",
			refusal: refusal{
				status: http.StatusBadRequest, contentType: "application/json",
				body:  `{"code":"invalid_argument","message":"refused"}`,
				lines: []fieldLine{{"X-Fora-Probe", headerProbe + "-first"}, {"X-Fora-Probe", headerProbe + "-second"}},
			},
			kind: foraconnect.CallRefused,
			want: map[string]string{"X-Fora-Probe": headerProbe + "-first, " + headerProbe + "-second"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			err := c.discover(t)
			wantCallError(t, err, c.kind)
			cerr := callErrorFrom(t, err)
			if cerr.Status != c.status {
				t.Errorf("Status = %d, want %d", cerr.Status, c.status)
			}
			for name, want := range c.want {
				if got := fieldValue(cerr.Header, name); got != want {
					t.Errorf("%s = %q, want %q", name, got, want)
				}
			}
			// Lowercase reads the same field: http.Header canonicalizes on read.
			for name, want := range c.want {
				if got := fieldValue(cerr.Header, strings.ToLower(name)); got != want {
					t.Errorf("lowercase %s = %q, want %q", name, got, want)
				}
			}
			assertFieldsNotRendered(t, cerr)
		})
	}
}

// TestARefusalsStatusIsRendered pins the visible half of the status: an RPC refusal
// now names it, as the content leg's always did.
func TestARefusalsStatusIsRendered(t *testing.T) {
	t.Parallel()
	err := unauthenticated.discover(t)
	if msg := callErrorFrom(t, err).Error(); !strings.Contains(msg, "(HTTP 401 Unauthorized)") {
		t.Errorf("the message does not name the status: %s", msg)
	}
}

func TestARedirectOrAnUnreadableSuccessCarriesNoStatusOrHeaderFields(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		refusal
	}{
		{
			name: "a refused redirect",
			refusal: refusal{
				status: http.StatusFound, contentType: "text/plain",
				lines: []fieldLine{
					{"Location", "https://elsewhere.test/next?token=" + headerProbe},
					{"X-Fora-Probe", headerProbe},
				},
			},
		},
		{
			name: "a 2xx that is not a FORA answer",
			refusal: refusal{
				status: http.StatusOK, contentType: "text/html", body: "<html></html>",
				lines: []fieldLine{{"X-Fora-Probe", headerProbe}},
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			cerr := callErrorFrom(t, c.discover(t))
			if cerr.Status != 0 {
				t.Errorf("Status = %d, want 0", cerr.Status)
			}
			if cerr.Header != nil {
				t.Errorf("Header = %v, want nil", cerr.Header)
			}
		})
	}
}

func TestAStrictlyRefusedEnvelopeKeepsItsStatusAndHeaderFields(t *testing.T) {
	t.Parallel()
	// An unknown envelope member: the answer is refused, and what the peer said about
	// itself — its code, its status, its header fields — stays readable.
	unknownMember := refusal{
		http.StatusUnauthorized, "application/json",
		`{"code":"unauthenticated","message":"the request is not signed","bogus":true}`,
		[]fieldLine{acceptSignatureLine},
	}
	err := unknownMember.discover(t, foraconnect.WithStrictDecoding())
	wantCallError(t, err, foraconnect.CallMalformed)
	cerr := callErrorFrom(t, err)
	if cerr.Code != connectrpc.CodeUnauthenticated {
		t.Errorf("Code = %v, want unauthenticated", cerr.Code)
	}
	if cerr.Status != http.StatusUnauthorized {
		t.Errorf("Status = %d, want 401", cerr.Status)
	}
	if got := fieldValue(cerr.Header, helpers.AcceptSignatureHeader); got != helpers.AcceptSignature(false) {
		t.Errorf("Accept-Signature = %q, want %q", got, helpers.AcceptSignature(false))
	}
}

func TestEveryRPCFaceCarriesARefusalsHeaderFields(t *testing.T) {
	t.Parallel()
	onEachRPCFace(t, unauthenticated, wantSignatureAsked)
}

// TestTheOfferDerivedLegCarriesARefusalsHeaderFields covers the leg a usage report
// takes: an Exchange the offer named, resolved from its own manifest, over the
// guarded transport.
func TestTheOfferDerivedLegCarriesARefusalsHeaderFields(t *testing.T) {
	err := reportUsageToAnswering(t, unauthenticated.answer())
	wantSignatureAsked(t, err)
}

// TestTheSDKsOwnServerRefusalIsReadable closes the loop with the server binding: an
// unsigned call to a real verifying handler is answered 401, and the Accept-Signature
// that handler writes reaches the caller on the CallError.
func TestTheSDKsOwnServerRefusalIsReadable(t *testing.T) {
	t.Parallel()
	sig := newSigningFixture(t)
	srv := serveExchange(t, sig, &stubExchange{})

	err := discoverError(context.Background(), srv)
	wantCallError(t, err, foraconnect.CallRefused)
	wantSignatureAsked(t, err)
}

// TestTheDeliveryFetchCarriesTheEdgesRefusalFields covers the content leg: a refused
// proof is answered with the Accept-Signature that asks for the right one, a 403
// carries the discovery headers helpers.ParseDiscoveryHint reads, and a redirect
// carries nothing.
func TestTheDeliveryFetchCarriesTheEdgesRefusalFields(t *testing.T) {
	sig := newSigningFixture(t)
	fetch := func(t *testing.T, srv *harness.Peer) *foraconnect.CallError {
		t.Helper()
		_, err := sig.fetchClient(srv).Fetch(context.Background(), srv.URL+"/doc?agent_id=tp")
		return callErrorFrom(t, err)
	}

	t.Run("a refused proof is asked for again", func(t *testing.T) {
		edge := refusalAnswer(t, http.StatusUnauthorized, "application/json",
			`{"error":"unauthorized","reason":"pop_sig_invalid"}`,
			fieldLine{helpers.AcceptSignatureHeader, helpers.PoPAcceptSignature})
		cerr := fetch(t, edge)
		if cerr.Status != http.StatusUnauthorized {
			t.Errorf("Status = %d, want 401", cerr.Status)
		}
		if got := fieldValue(cerr.Header, helpers.AcceptSignatureHeader); got != helpers.PoPAcceptSignature {
			t.Errorf("Accept-Signature = %q, want %q", got, helpers.PoPAcceptSignature)
		}
		assertFieldsNotRendered(t, cerr)
	})

	t.Run("a 403 names where the terms are", func(t *testing.T) {
		const rules, exchange = "https://publisher.test/.well-known/fora.json", vectorio.ExchangeHost
		edge := refusalAnswer(t, http.StatusForbidden, "application/json", `{"error":"forbidden"}`,
			fieldLine{helpers.ContentRulesHeader, rules}, fieldLine{helpers.ExchangeHeader, exchange})
		cerr := fetch(t, edge)
		hint := helpers.ParseDiscoveryHint(cerr.Status, cerr.Header)
		if hint.ContentRulesState != helpers.HintValid || hint.ContentRules != rules {
			t.Errorf("content rules = %q (%v), want %q valid", hint.ContentRules, hint.ContentRulesState, rules)
		}
		if hint.ExchangeState != helpers.HintValid || hint.Exchange != exchange {
			t.Errorf("exchange = %q (%v), want %q valid", hint.Exchange, hint.ExchangeState, exchange)
		}
	})

	t.Run("a redirect carries nothing", func(t *testing.T) {
		edge := refusalAnswer(t, http.StatusFound, "text/plain", "",
			fieldLine{"Location", "https://elsewhere.test/doc?token=" + headerProbe},
			fieldLine{"X-Fora-Probe", headerProbe})
		cerr := fetch(t, edge)
		if cerr.Header != nil {
			t.Errorf("Header = %v, want nil", cerr.Header)
		}
	})
}
