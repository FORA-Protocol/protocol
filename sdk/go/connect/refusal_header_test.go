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
	"net/http/httptest"
	"strings"
	"testing"

	connectrpc "connectrpc.com/connect"

	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	foraserver "github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// fieldValue reads a field the way the Python and TypeScript clients return it: every
// line of it, joined with ", ".
func fieldValue(h http.Header, name string) string {
	return strings.Join(h.Values(name), ", ")
}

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

const (
	unauthenticatedEnvelope = `{"code":"unauthenticated","message":"the request is not signed"}`
	// headerProbe is a value no message carries by accident, so its absence from
	// Error() is evidence rather than luck.
	headerProbe = "probe-6c1f0e"
)

var acceptSignatureLine = fieldLine{helpers.AcceptSignatureHeader, helpers.AcceptSignature(false)}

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

// TestTheSDKsOwnServerRefusalIsReadable closes the loop with the server binding: an
// unsigned call to a real verifying handler is answered 401, and the Accept-Signature
// that handler writes reaches the caller on the CallError.
func TestTheSDKsOwnServerRefusalIsReadable(t *testing.T) {
	t.Parallel()
	sig := newSigningFixture(t)
	path, h := foraserver.NewExchangeServiceHandler(&stubExchange{}, foraserver.WithKeyResolver(sig.resolver))
	mux := http.NewServeMux()
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	err := discoverError(context.Background(), srv.URL)
	wantCallError(t, err, foraconnect.CallRefused)
	wantSignatureAsked(t, err)
}
