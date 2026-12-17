package connectserver_test

// The exported reject writer. These tests exist because the classification has a
// SECOND consumer: a mount whose gate carries its own resource-limit sentinel calls
// RejectCode and WriteReject rather than re-deriving the 413/429/401 split. That is
// only worth doing if the exported functions are the same ones this package's own
// handlers answer with, so the first test compares the two byte for byte.

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	connectrpc "connectrpc.com/connect"

	foraserver "github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

// TestWriteReject_MountAnswerIsTheExportedWriterAnswer is the load-bearing one. A
// consumer delegating to WriteReject gets the mount's answer only if WriteReject IS
// what the mount calls; a second writer that merely agrees today is the drift this
// export exists to remove. Driven end to end through a real mount rather than
// through the writer twice, so a change to either side breaks it.
func TestWriteReject_MountAnswerIsTheExportedWriterAnswer(t *testing.T) {
	t.Parallel()
	const capBytes = 64 << 10
	srv := mountCatalog(t, &catalogEcho{}, foraserver.WithMaxRequestBytes(capBytes))

	resp := postRaw(t, srv.Target, "/fora.v1.CatalogService/PushResources", oversizeJSON(capBytes*2))
	mountBody := resp.Body

	// The error the mount refused with: MaxBytesHandler caps the body, so the
	// buffering read fails with exactly this, unwrapped.
	overCap := &http.MaxBytesError{Limit: capBytes}
	rec := httptest.NewRecorder()
	foraserver.WriteReject(rec, foraserver.RejectCode(overCap), overCap)

	if rec.Code != resp.Status {
		t.Errorf("status: writer = %d, mount = %d — the mount answers from a different writer",
			rec.Code, resp.Status)
	}
	if got, want := rec.Header().Get("Content-Type"), resp.Header.Get("Content-Type"); got != want {
		t.Errorf("content-type: writer = %q, mount = %q", got, want)
	}
	if got := rec.Body.String(); got != string(mountBody) {
		t.Errorf("body: writer = %s, mount = %s", got, mountBody)
	}
}

func TestRejectCode_ClassifiesEachRejectionClass(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		err  error
		want connectrpc.Code
	}{
		{"over-cap body", &http.MaxBytesError{Limit: 1}, connectrpc.CodeResourceExhausted},
		{
			"over-cap body wrapped",
			fmt.Errorf("read: %w", &http.MaxBytesError{Limit: 1}),
			connectrpc.CodeResourceExhausted,
		},
		{"hop budget", helpers.ErrTooManyHops, connectrpc.CodeResourceExhausted},
		{"hop budget wrapped", fmt.Errorf("gate: %w", helpers.ErrTooManyHops), connectrpc.CodeResourceExhausted},
		{"replay", foraserver.ErrReplayed, connectrpc.CodeUnauthenticated},
		{"broken chain", helpers.ErrBrokenSignatureChain, connectrpc.CodeUnauthenticated},
		{
			"broken chain wrapped",
			fmt.Errorf("verify: %w", helpers.ErrBrokenSignatureChain),
			connectrpc.CodeUnauthenticated,
		},
		{"unclassified", errors.New("bad signature"), connectrpc.CodeUnauthenticated},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := foraserver.RejectCode(tc.err); got != tc.want {
				t.Errorf("RejectCode(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// TestWriteReject_StatusAgreesWithTheCodeItIsGiven pins the split, including the
// case the exported form makes reachable for the first time: a caller supplying a
// code that is not a resource limit. Answering 413 there would contradict the body,
// which names the code the caller passed.
func TestWriteReject_StatusAgreesWithTheCodeItIsGiven(t *testing.T) {
	t.Parallel()
	overCap := &http.MaxBytesError{Limit: 1}
	cases := []struct {
		name string
		code connectrpc.Code
		err  error
		want int
	}{
		{"over cap is 413", connectrpc.CodeResourceExhausted, overCap, http.StatusRequestEntityTooLarge},
		{"hop budget is 429", connectrpc.CodeResourceExhausted, helpers.ErrTooManyHops, http.StatusTooManyRequests},
		{"signature is 401", connectrpc.CodeUnauthenticated, errors.New("bad signature"), http.StatusUnauthorized},
		{"over cap called unauthenticated is 401", connectrpc.CodeUnauthenticated, overCap, http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			foraserver.WriteReject(rec, tc.code, tc.err)
			if rec.Code != tc.want {
				t.Errorf("status = %d, want %d — the status and the body must name one verdict",
					rec.Code, tc.want)
			}
			if body := answerIn(t, rec.Body.Bytes()); body["code"] != tc.code.String() {
				t.Errorf("body code = %q, want %q — the body reports the verdict the caller passed",
					body["code"], tc.code.String())
			}
		})
	}
}

// TestWriteReject_CodeOutsideTheSeamIsRefusedNotTranslated pins the accepted domain.
// The writer answers the seam's two verdicts; a code it does not model is NOT run
// through Connect's canonical code→status table — connect-go keeps that unexported,
// and a copy of it here would be the second authority this function exists to remove.
// It is refused 401, with the body still reporting what the caller passed so a misuse
// is visible in the response rather than translated away, and carrying no details: only
// a signature refusal has a reason block.
func TestWriteReject_CodeOutsideTheSeamIsRefusedNotTranslated(t *testing.T) {
	t.Parallel()
	for _, code := range []connectrpc.Code{
		connectrpc.CodeInvalidArgument,
		connectrpc.CodeNotFound,
		connectrpc.CodePermissionDenied,
		connectrpc.CodeInternal,
		connectrpc.CodeUnavailable,
	} {
		t.Run(code.String(), func(t *testing.T) {
			rec := httptest.NewRecorder()
			foraserver.WriteReject(rec, code, errors.New("refused"))
			if rec.Code != http.StatusUnauthorized {
				t.Errorf(
					"code %v answered %d, want 401 — a verdict the seam does not model is refused, never translated",
					code,
					rec.Code,
				)
			}
			body := answerIn(t, rec.Body.Bytes())
			assertEnvelopeKeys(t, body, false)
			if body["code"] != code.String() {
				t.Errorf(
					"body code = %q, want %q — the writer reports the verdict it was given, so a misuse stays visible",
					body["code"],
					code.String(),
				)
			}
		})
	}
}

// TestWriteReject_NeverAnswersSuccess holds the one property no caller may break now
// that the code is theirs to choose: this writes a REFUSAL, whatever it is handed.
func TestWriteReject_NeverAnswersSuccess(t *testing.T) {
	t.Parallel()
	for code := connectrpc.Code(0); code <= connectrpc.Code(20); code++ {
		rec := httptest.NewRecorder()
		foraserver.WriteReject(rec, code, errors.New("refused"))
		if rec.Code < 400 {
			t.Errorf("code %v answered %d — a reject writer must never answer success", code, rec.Code)
		}
	}
}

// TestWriteReject_BodyCarriesOnlyCodeMessageAndTheTypedDetail pins the response shape
// now that it is a public contract. Each case's message is its error's own text, so a
// caller learns what it publishes by rejecting with a wrapped internal error. An
// Unauthenticated refusal adds exactly one details entry, the fora.v1.ErrorDetail
// carrying the typed reason; a resource-limit refusal adds nothing. No other key
// leaves either way.
func TestWriteReject_BodyCarriesOnlyCodeMessageAndTheTypedDetail(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name        string
		code        connectrpc.Code
		err         error
		wantDetails bool
	}{
		{"unauthenticated", connectrpc.CodeUnauthenticated, errors.New("signature verification failed"), true},
		{"resource exhausted", connectrpc.CodeResourceExhausted, helpers.ErrTooManyHops, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			foraserver.WriteReject(rec, tc.code, tc.err)

			body := answerIn(t, rec.Body.Bytes())
			assertEnvelopeKeys(t, body, tc.wantDetails)
			if body["message"] != tc.err.Error() {
				t.Errorf("message = %v, want the error's own text %q", body["message"], tc.err.Error())
			}
			assertTypedDetails(t, tc.code, body["details"], tc.wantDetails)
			if got := len(rec.Header()); got != 1 || rec.Header().Get("Content-Type") != "application/json" {
				t.Errorf("writer set headers %v, want only Content-Type: application/json", rec.Header())
			}
		})
	}
}

// TestWriteReject_ARefusedMemberIsAnsweredWithoutItsRule: the writer takes the error and
// the code from its caller. For a refused Signature-Agent member, whichever code it is
// given, the body names neither the member nor the rule that refused it. A request's is
// the body for a signature that does not verify; a delivery proof's is the body for the
// text of the proof's own refusal without its cause, bad_signature_agent. Each expected
// body is written for an error that is no member refusal, so it does not depend on how
// the writer answers one. Under Unauthenticated the answer carries the Accept-Signature
// of what was refused, the RPC value for a request and PoPAcceptSignature for a proof,
// and under the other codes none.
func TestWriteReject_ARefusedMemberIsAnsweredWithoutItsRule(t *testing.T) {
	t.Parallel()
	const value = "https://agent.example/keys"
	coarseProof := errors.New((&helpers.PoPError{Reason: helpers.PoPBadSignatureAgent}).Error())
	for name, refused := range map[string]memberRefusal{
		"request": {
			fmt.Errorf("%w: %q", helpers.ErrSignatureAgentNotKeyDirectory, value), helpers.ErrSignatureVerify,
			helpers.AcceptSignature(),
		},
		"proof": {refusedProof(t, value), coarseProof, helpers.PoPAcceptSignature},
	} {
		requireMemberAndRule(t, refused.err, value)
		for _, code := range []connectrpc.Code{
			connectrpc.CodeUnauthenticated, connectrpc.CodeInvalidArgument, connectrpc.CodeResourceExhausted,
		} {
			t.Run(name+"/"+code.String(), func(t *testing.T) { assertAnsweredWithoutRule(t, code, refused, value) })
		}
	}
}

// memberRefusal is a refused Signature-Agent member as the writer is handed it (err), an
// error that is no member refusal whose body the writer must write for it (answer), and
// the Accept-Signature its 401 carries.
type memberRefusal struct {
	err, answer error
	accept      string
}

// requireMemberAndRule fails t unless err names the member value and carries the rule that
// refused it: what the answer must leave out.
func requireMemberAndRule(t *testing.T, err error, value string) {
	t.Helper()
	if !strings.Contains(err.Error(), value) {
		t.Fatalf("the error %q does not name the member it refused", err)
	}
	if !errors.Is(err, helpers.ErrSignatureAgentNotKeyDirectory) {
		t.Fatalf("the error %q does not carry the rule that refused the member", err)
	}
}

// assertAnsweredWithoutRule holds the writer's answer to refused.err under code: the body
// of refused.answer, naming neither value nor a member rule's token, and refused.accept as
// its Accept-Signature under Unauthenticated, none under another code.
func assertAnsweredWithoutRule(t *testing.T, code connectrpc.Code, refused memberRefusal, value string) {
	t.Helper()
	header, got := rejectAnswerOf(t, code, refused.err)
	if want := rejectBodyOf(t, code, refused.answer); !reflect.DeepEqual(got, want) {
		t.Errorf("body = %v, want %v", got, want)
	}
	if body := fmt.Sprint(got); strings.Contains(body, value) || strings.Contains(body, "signature_agent_") {
		t.Errorf("body %s names the member or the rule that refused it", body)
	}
	accept := ""
	if code == connectrpc.CodeUnauthenticated {
		accept = refused.accept
	}
	if got := header.Get(helpers.AcceptSignatureHeader); got != accept {
		t.Errorf("Accept-Signature = %q, want %q", got, accept)
	}
}

// refusedProof is what the delivery-proof verifier answers a proof the SDK signed over a
// Signature-Agent member that names value, as that member is sent (stack.Member).
func refusedProof(t *testing.T, value string) error {
	t.Helper()
	_, err := stack.KeyedMember(value).VerifyProof(t, stack.HarnessProof(t))
	_ = stack.Refused(t, err, string(helpers.PoPBadSignatureAgent))
	return err
}

// assertEnvelopeKeys checks that body holds code, message and, when wanted, details.
func assertEnvelopeKeys(t *testing.T, body map[string]any, wantDetails bool) {
	t.Helper()
	wantKeys := 2
	if wantDetails {
		wantKeys = 3
	}
	if len(body) != wantKeys || body["code"] == nil || body["message"] == nil {
		t.Errorf("body carries %v, want the keys code and message (and details: %v) only",
			body, wantDetails)
	}
}

// assertTypedDetails checks the details member: absent, or one fora.v1.ErrorDetail.
func assertTypedDetails(t *testing.T, code connectrpc.Code, member any, wantDetails bool) {
	t.Helper()
	if !wantDetails {
		if member != nil {
			t.Errorf("a %v refusal carries details %v; only a signature refusal has a reason block",
				code, member)
		}
		return
	}
	details, _ := member.([]any)
	if len(details) != 1 {
		t.Errorf("details = %v, want exactly one entry", member)
		return
	}
	if entry, _ := details[0].(map[string]any); entry["type"] != "fora.v1.ErrorDetail" {
		t.Errorf("details[0] = %v, want a fora.v1.ErrorDetail", details[0])
	}
}

func TestIsBodyTooLarge_MatchesTheStdlibSignalOnly(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"stdlib signal", &http.MaxBytesError{Limit: 1}, true},
		{"stdlib signal wrapped", fmt.Errorf("read: %w", &http.MaxBytesError{Limit: 1}), true},
		// A predicate that matched on text would accept this, and a caller reading
		// an over-cap verdict off a peer's error string is exactly the drift the
		// exported predicate exists to prevent.
		{"same text, not the signal", errors.New("http: request body too large"), false},
		{"another resource limit", helpers.ErrTooManyHops, false},
		{"nil", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := foraserver.IsBodyTooLarge(tc.err); got != tc.want {
				t.Errorf("IsBodyTooLarge(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
