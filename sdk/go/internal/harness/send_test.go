package harness_test

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

// postTo builds a POST of body to url, with the header field name: value.
func postTo(t *testing.T, url string, body []byte, name, value string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(name, value)
	return req
}

func TestTargetDoSendsTheRequestAndReturnsTheWholeReply(t *testing.T) {
	peer := harness.NewPeer(t)
	peer.Route("/x", harness.Bytes([]byte("body")).WithStatus(http.StatusTeapot).WithHeader("X-Test", "a"))

	reply := peer.Do(t, postTo(t, peer.URLFor("/x?q=1"), []byte("sent"), "X-Probe", "one"))

	if reply.Status != http.StatusTeapot || string(reply.Body) != "body" || reply.Header.Get("X-Test") != "a" {
		t.Fatalf("reply = %d %q %v, want 418 \"body\" with X-Test a", reply.Status, reply.Body, reply.Header)
	}
	got := peer.Only(t)
	if got.Method != http.MethodPost || got.RawQuery != "q=1" || string(got.Body) != "sent" ||
		got.Get("x-probe") != "one" {
		t.Fatalf("the peer recorded %+v, want the POST as sent", got)
	}
}

func TestSendReportsARequestThatGotNoResponse(t *testing.T) {
	peer := harness.NewPeer(t)
	// A transport that trusts no root but the system's refuses the peer's certificate.
	_, err := harness.Send(harness.OwnClient(t, harness.Target{}).Transport, postTo(t, peer.URL, nil, "X", "y"))
	peer.Untrusted(t, err)
}

func TestReplaySendsTheRecordedRequestAgainWithItsEdits(t *testing.T) {
	peer := harness.NewPeer(t)
	first := postTo(t, peer.URLFor("/r?a=b"), []byte("payload"), "X-Probe", "first")
	first.Header.Set("X-Keep", "kept")
	peer.Do(t, first)
	recorded := peer.Only(t)

	again := recorded.Replay(t, peer.URL)
	again.Header.Set("X-Probe", "second")
	peer.Do(t, again)

	reqs := peer.Requests()
	if len(reqs) != 2 {
		t.Fatalf("the peer holds %d requests, want 2", len(reqs))
	}
	second := reqs[1]
	if second.Method != http.MethodPost || second.Path != "/r" || second.RawQuery != "a=b" ||
		string(second.Body) != "payload" {
		t.Fatalf("replayed request = %+v, want the first one's method, path, query and body", second)
	}
	if second.Get("X-Keep") != "kept" {
		t.Fatalf("X-Keep = %q on the replayed request, want the recorded value", second.Get("X-Keep"))
	}
	if recorded.Get("X-Probe") != "first" || second.Get("X-Probe") != "second" || second.Get("absent") != "" {
		t.Fatalf("fields %q then %q, want first then the edit", recorded.Get("X-Probe"), second.Get("X-Probe"))
	}
}
