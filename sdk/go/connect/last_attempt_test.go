package connect_test

// A call an interceptor retries reports its last attempt. The client records what each
// request it sends receives, and clears that record before every request, so a failure
// never describes an earlier attempt: not its status, not its header fields, not the
// judgment that the peer answered, and, under strict decoding, not its error envelope.
//
// The peer's answers are scripted, one per attempt, so each attempt's outcome is exact;
// the client builds its own transports to reach the peer, so all of them run.

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	connectrpc "connectrpc.com/connect"

	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

// scripted answers the nth request the peer receives with the nth answer, and repeats the
// last answer for any request past the script. An answer is what a peer sends back, or
// harness.Reset, a connection dropped with no answer at all.
func scripted(t *testing.T, answers ...harness.Answer) *harness.Peer {
	t.Helper()
	peer := harness.NewPeer(t)
	var sent atomic.Int32
	peer.AnswerFunc(func(harness.Request) harness.Answer {
		n := int(sent.Add(1)) - 1
		return answers[min(n, len(answers)-1)]
	})
	return peer
}

// retryOnce is an application interceptor that sends a failed call once more.
var retryOnce = connectrpc.UnaryInterceptorFunc(func(next connectrpc.UnaryFunc) connectrpc.UnaryFunc {
	return func(ctx context.Context, req connectrpc.AnyRequest) (connectrpc.AnyResponse, error) {
		if resp, err := next(ctx, req); err == nil {
			return resp, nil
		}
		return next(ctx, req)
	}
})

// retriedFailure runs one Discover through retryOnce against the two attempts and
// returns its typed failure.
func retriedFailure(
	t *testing.T, first, second harness.Answer, opts ...foraconnect.ClientOption,
) *foraconnect.CallError {
	t.Helper()
	peer := scripted(t, first, second)
	opts = append(opts, foraconnect.WithInterceptors(retryOnce))
	err := discoverError(context.Background(), peer, opts...)
	if sent := len(peer.Requests()); sent != 2 {
		t.Fatalf("the call sent %d requests, want 2", sent)
	}
	return callErrorFrom(t, err)
}

var retryAfterLine = fieldLine{"Retry-After", "86400"}

// drainingAttempt is an attempt a draining gateway answers.
var drainingAttempt = refusal{http.StatusServiceUnavailable, "text/plain", "draining", []fieldLine{retryAfterLine}}

func TestARetriedCallReportsItsLastAttempt(t *testing.T) {
	t.Parallel()
	t.Run("an answer and then none carries nothing of the answer",
		reportsNoneOfAnEarlierAnswer)
	t.Run("two answers report the second, and only its fields",
		reportsTheSecondAnswer)
	t.Run("under strict decoding an earlier envelope is not judged in place of the last request",
		ignoresAnEarlierEnvelope)
}

func reportsNoneOfAnEarlierAnswer(t *testing.T) {
	t.Parallel()
	cerr := retriedFailure(t,
		drainingAttempt.answer(),
		harness.Reset())
	if cerr.Kind != foraconnect.CallUnreachable {
		t.Errorf("Kind = %v, want CallUnreachable: %v", cerr.Kind, cerr)
	}
	if cerr.Status != 0 {
		t.Errorf("Status = %d, want 0: the last request got no answer", cerr.Status)
	}
	if cerr.Header != nil {
		t.Errorf("Header = %v, want nil", cerr.Header)
	}
	if cerr.Code != 0 {
		t.Errorf("Code = %v, want none: no peer answered the last request", cerr.Code)
	}
	if msg := cerr.Error(); strings.Contains(msg, "HTTP 503") {
		t.Errorf("the message names the earlier attempt's status: %s", msg)
	}
}

func reportsTheSecondAnswer(t *testing.T) {
	t.Parallel()
	cerr := retriedFailure(t,
		drainingAttempt.answer(),
		unauthenticated.answer())
	if cerr.Kind != foraconnect.CallRefused || cerr.Status != http.StatusUnauthorized {
		t.Fatalf("got %v with status %d, want a 401 refusal: %v", cerr.Kind, cerr.Status, cerr)
	}
	if cerr.Code != connectrpc.CodeUnauthenticated {
		t.Errorf("Code = %v, want unauthenticated", cerr.Code)
	}
	if got := fieldValue(cerr.Header, helpers.AcceptSignatureHeader); got != helpers.AcceptSignature(false) {
		t.Errorf("Accept-Signature = %q, want %q", got, helpers.AcceptSignature(false))
	}
	if got := cerr.Header.Values("Retry-After"); got != nil {
		t.Errorf("Retry-After = %q, want none: it was the earlier attempt's", got)
	}
}

func ignoresAnEarlierEnvelope(t *testing.T) {
	t.Parallel()
	cerr := retriedFailure(t,
		refusal{
			http.StatusTooManyRequests, "application/json",
			`{"code":"resource_exhausted","message":"slow down","bogus":true}`,
			[]fieldLine{retryAfterLine},
		}.answer(),
		harness.Reset(),
		foraconnect.WithStrictDecoding())
	if cerr.Kind != foraconnect.CallUnreachable {
		t.Errorf("Kind = %v, want CallUnreachable: the last request got no answer to refuse: %v", cerr.Kind, cerr)
	}
	if cerr.Status != 0 || cerr.Code != 0 {
		t.Errorf("Status = %d, Code = %v; want neither", cerr.Status, cerr.Code)
	}
}
