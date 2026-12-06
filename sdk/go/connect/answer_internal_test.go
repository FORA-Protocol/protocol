package connect

// The answer recorder keeps the record of one round trip. Each request clears what an
// earlier request on the same call recorded before it is sent, so no answer at all, or
// an answer that stores nothing, leaves nothing of an earlier attempt behind; an answer
// that does store something is recorded as before.

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

// recorderTo is the answer recorder over the transport of a client that trusts the peer,
// which sends the request over the peer network and hands the answer back.
func recorderTo(t *testing.T, peer *harness.Peer) answerRecorder {
	t.Helper()
	return answerRecorder{next: harness.OwnTransport(t, peer.Target)}
}

// received is the answer a round trip returned: the fields of its response the tests
// read. Its body is closed when the test ends.
type received struct {
	StatusCode int
	Header     http.Header
	Body       io.ReadCloser
}

// roundTrip sends req through the recorder over the peer. The answer is nil when the round
// trip failed.
func roundTrip(t *testing.T, peer *harness.Peer, req *http.Request) (*received, error) {
	t.Helper()
	resp, err := recorderTo(t, peer).RoundTrip(req)
	if resp == nil {
		return nil, err
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return &received{StatusCode: resp.StatusCode, Header: resp.Header, Body: resp.Body}, err
}

// answeringPeer is a peer that answers every request with a.
func answeringPeer(t *testing.T, a harness.Answer) *harness.Peer {
	t.Helper()
	peer := harness.NewPeer(t)
	peer.Answer(a)
	return peer
}

const earlierEnvelope = `{"code":"resource_exhausted","message":"slow down","bogus":true}`

// afterAnEarlierAttempt returns a request on a call whose holder and capture already
// hold an earlier attempt's record: a 503 with its Retry-After, and that answer's error
// body.
func afterAnEarlierAttempt(t *testing.T, peer *harness.Peer) (*http.Request, *answerHolder, *envelopeCapture) {
	t.Helper()
	holder := &answerHolder{}
	holder.last.Store(&answer{status: http.StatusServiceUnavailable, header: http.Header{"Retry-After": {"86400"}}})
	capture := &envelopeCapture{}
	capture.store([]byte(earlierEnvelope))
	ctx := context.WithValue(context.WithValue(context.Background(), answerKey{}, holder), envelopeKey{}, capture)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		peer.URLFor("/fora.v1.ExchangeService/DiscoverResources"), http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	return req, holder, capture
}

func assertNoCapture(t *testing.T, capture *envelopeCapture) {
	t.Helper()
	if body, ok := capture.load(); ok {
		t.Errorf("the capture keeps an error body this round trip did not receive: %q", body)
	}
}

// assertNoEarlierBody fails when the capture keeps a body this round trip did not receive.
// A bodiless answer is a zero-byte body on the wire, which the capture may store as empty
// (emptyOK); what it must not hold is the earlier attempt's.
func assertNoEarlierBody(t *testing.T, capture *envelopeCapture, emptyOK bool) {
	t.Helper()
	if !emptyOK {
		assertNoCapture(t, capture)
		return
	}
	if body, ok := capture.load(); ok && len(body) != 0 {
		t.Errorf("the capture keeps a body this round trip did not receive: %q", body)
	}
}

func readAll(t *testing.T, body io.Reader) string {
	t.Helper()
	b, err := io.ReadAll(body)
	if err != nil {
		t.Fatalf("read the body: %v", err)
	}
	return string(b)
}

func TestARoundTripThatGetsNoAnswerLeavesNoRecord(t *testing.T) {
	t.Parallel()
	peer := answeringPeer(t, harness.Reset())
	req, holder, capture := afterAnEarlierAttempt(t, peer)
	resp, err := roundTrip(t, peer, req)
	if resp != nil || !errors.Is(err, io.EOF) {
		t.Fatalf("got %v, %v; want the transport's failure unchanged", resp, err)
	}
	peer.Reached(t, "/fora.v1.ExchangeService/DiscoverResources", err)
	if last := holder.last.Load(); last != nil {
		t.Errorf("the holder keeps an earlier attempt's answer: %+v", *last)
	}
	assertNoCapture(t, capture)
}

func TestARoundTripRecordsOnlyWhatItReceived(t *testing.T) {
	t.Parallel()
	t.Run("a success", recordsASuccess)
	t.Run("an error answer", recordsAnErrorAnswer)
}

func recordsASuccess(t *testing.T) {
	t.Parallel()
	peer := answeringPeer(t, harness.JSON(map[string]any{}))
	req, holder, capture := afterAnEarlierAttempt(t, peer)
	if _, err := roundTrip(t, peer, req); err != nil {
		t.Fatal(err)
	}
	last := holder.last.Load()
	if last == nil || last.status != http.StatusOK || last.header != nil {
		t.Errorf("record = %+v, want status 200 and no header fields", last)
	}
	assertNoCapture(t, capture)
}

func recordsAnErrorAnswer(t *testing.T) {
	t.Parallel()
	const envelope = `{"code":"unauthenticated","message":"the request is not signed"}`
	peer := answeringPeer(t, harness.Bytes([]byte(envelope)).WithStatus(http.StatusUnauthorized).
		WithHeader("Content-Type", "application/json").WithHeader("Accept-Signature", "sig1=()"))
	req, holder, capture := afterAnEarlierAttempt(t, peer)
	got, err := roundTrip(t, peer, req)
	if err != nil {
		t.Fatal(err)
	}
	last := holder.last.Load()
	if last == nil || last.status != http.StatusUnauthorized {
		t.Fatalf("record = %+v, want status 401", last)
	}
	if v := last.header.Get("Retry-After"); v != "" {
		t.Errorf("the record keeps the earlier attempt's Retry-After %q", v)
	}
	got.Header.Set("Accept-Signature", "changed after the round trip")
	if v := last.header.Get("Accept-Signature"); v != "sig1=()" {
		t.Errorf("Accept-Signature = %q; the record must hold a copy of the answer's fields", v)
	}
	if body, ok := capture.load(); !ok || string(body) != envelope {
		t.Errorf("capture = %q (%v), want this answer's envelope", body, ok)
	}
	if body := readAll(t, got.Body); body != envelope {
		t.Errorf("the body reads %q downstream, want it whole", body)
	}
}

// An error answer can arrive and still store no body: one past the read cap, one in a
// coding this client did not ask for, or one with no body. The earlier attempt's body
// must not stand in for it.
func TestAnErrorAnswerThatStoresNoBodyLeavesNoEarlierOne(t *testing.T) {
	t.Parallel()
	pastTheCap := strings.Repeat("x", DefaultMaxRPCReadBytes+1)
	cases := []struct {
		name   string
		answer harness.Answer
		reads  string
	}{
		{"past the read cap", unavailableJSON([]byte(pastTheCap)), pastTheCap},
		{
			"in a coding this client did not ask for",
			unavailableJSON([]byte{0x0b, 0x02}).WithHeader("Content-Encoding", "br"), "\x0b\x02",
		},
		{"with no body", unavailableJSON(nil), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			peer := answeringPeer(t, c.answer)
			req, holder, capture := afterAnEarlierAttempt(t, peer)
			got, err := roundTrip(t, peer, req)
			if err != nil {
				t.Fatal(err)
			}
			if last := holder.last.Load(); last == nil || last.status != http.StatusServiceUnavailable {
				t.Errorf("record = %+v, want this answer's status", last)
			}
			assertNoEarlierBody(t, capture, c.reads == "")
			if got.Body != nil {
				if body := readAll(t, got.Body); body != c.reads {
					t.Errorf("the body reads %d bytes downstream, want %d", len(body), len(c.reads))
				}
			}
		})
	}
}

func TestARequestNoVerbSentPassesThroughUntouched(t *testing.T) {
	t.Parallel()
	peer := answeringPeer(t, harness.Bytes([]byte("draining")).
		WithStatus(http.StatusServiceUnavailable).WithHeader("Retry-After", "1"))
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, peer.URLFor("/"), http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	got, err := roundTrip(t, peer, req)
	if err != nil {
		t.Fatal(err)
	}
	if got.StatusCode != http.StatusServiceUnavailable || got.Header.Get("Retry-After") != "1" ||
		readAll(t, got.Body) != "draining" {
		t.Fatalf("got %v; want the transport's response untouched", got)
	}
}

// unavailableJSON is a 503 answer that claims a JSON body and sends body.
func unavailableJSON(body []byte) harness.Answer {
	return harness.Bytes(body).WithStatus(http.StatusServiceUnavailable).WithHeader("Content-Type", "application/json")
}
