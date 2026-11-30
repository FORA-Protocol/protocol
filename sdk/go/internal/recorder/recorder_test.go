package recorder_test

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/recorder"
)

// The transport records the body and passes a copy on, and leaves the caller's request
// as it was handed over: the RoundTripper contract lets it read and close the body, not
// replace it.
func TestTransportKeepsTheBodyAndLeavesTheRequestAlone(t *testing.T) {
	var forwarded string
	rec := &recorder.Transport{Answer: func(req *http.Request) (*http.Response, error) {
		b, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		forwarded = string(b)
		return recorder.Reply(http.StatusOK, nil, "")(req)
	}}
	body := io.NopCloser(strings.NewReader("payload"))
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://exchange.example/rpc", body)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}

	resp, err := rec.RoundTrip(req)
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	_ = resp.Body.Close()

	if req.Body != body {
		t.Error("RoundTrip replaced the caller's request body")
	}
	if forwarded != "payload" {
		t.Errorf("the answer read %q, want the body as sent", forwarded)
	}
	if got := string(rec.Last().Body); got != "payload" {
		t.Errorf("recorded body = %q, want the body as sent", got)
	}
}
