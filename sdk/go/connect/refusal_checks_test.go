package connect_test

// What the connect tests read off a refused answer: the header fields it carried, the
// 401 that asks for a signature, and a refused redirect's target, which a message must
// never name. The in-process tests and the peer tests both use them, so they sit in a
// file that declares no test (ADR-003 rule 5).

import (
	"net/http"
	"strings"
	"testing"

	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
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

// redirectTarget carries a credential in every part a URL can carry one: userinfo,
// the query and the fragment.
const redirectTarget = "https://user:pw-6c1f0e@elsewhere.test/next?token=s3cret-6c1f0e#frag-6c1f0e"

var redirectSecrets = []string{"pw-6c1f0e", "s3cret-6c1f0e", "frag-6c1f0e"}

// assertRedirectRedacted fails unless err is the refusal of a redirect whose message
// names no secret of the target, while still naming where it pointed.
func assertRedirectRedacted(t *testing.T, err error) {
	t.Helper()
	wantCallError(t, err, foraconnect.CallUnreachable)
	cerr := callErrorFrom(t, err)
	msg := cerr.Error()
	for _, secret := range redirectSecrets {
		if strings.Contains(msg, secret) {
			t.Errorf("the message names %q from the redirect target: %s", secret, msg)
		}
	}
	if !strings.Contains(msg, "elsewhere.test/next") {
		t.Errorf("the message no longer says where the redirect pointed: %s", msg)
	}
}
