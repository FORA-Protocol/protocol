package harness

import (
	"io"
	"net/http"
	"testing"
)

// Reply is a response a test has read in full: what a client sees of an answer when it
// sends a request it built itself, with no SDK client in between.
type Reply struct {
	// Status is the HTTP status.
	Status int
	// Header holds the response's header fields.
	Header http.Header
	// Body is the whole response body.
	Body []byte
}

// Sender is anything that sends one request and returns its response: a transport, such
// as the one core.NewSigningTransport builds.
type Sender interface {
	RoundTrip(*http.Request) (*http.Response, error)
}

// Send sends req through s, reads the whole response and closes it. A response of any
// status is a Reply; an error is a request that got no response.
func Send(s Sender, req *http.Request) (Reply, error) {
	resp, err := s.RoundTrip(req)
	if err != nil {
		return Reply{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return Reply{}, err
	}
	return Reply{Status: resp.StatusCode, Header: resp.Header, Body: body}, nil
}

// Do sends req, a request a test built to reach the target, over a connection that
// trusts the target's test CA and nothing else, and follows no redirect. It is how a
// test sends bytes no SDK client would, such as a request signed by hand, a request
// with a header the SDK never writes, or a recorded request sent again. It fails tb
// when the request gets no response.
func (t Target) Do(tb testing.TB, req *http.Request) Reply {
	tb.Helper()
	reply, err := Send(OwnClient(tb, t).Transport, req)
	if err != nil {
		tb.Fatalf("harness: send %s %s: %v", req.Method, req.URL, err)
	}
	return reply
}
