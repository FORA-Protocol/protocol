package harness

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// ClientOver returns the client a user builds over a transport of their own, such as a
// signing transport the SDK built, for a test that drives a plain Connect client or an
// SDK option that takes a client. Build the transport over OwnClient's Transport to reach
// a peer.
func ClientOver(tb testing.TB, rt http.RoundTripper) *http.Client {
	tb.Helper()
	return &http.Client{Transport: rt}
}

// AnsweringClient returns the client a user supplies that answers every request in place,
// without dialling: answer gives the header and the body of the reply to a request. It
// stands in for a peer that no address reaches, such as one name per request.
func AnsweringClient(tb testing.TB, answer func(*http.Request) (http.Header, []byte)) *http.Client {
	tb.Helper()
	return ClientOver(tb, inPlace(answer))
}

type inPlace func(*http.Request) (http.Header, []byte)

func (a inPlace) RoundTrip(req *http.Request) (*http.Response, error) {
	header, body := a(req)
	rec := httptest.NewRecorder()
	for name, values := range header {
		rec.Header()[name] = values
	}
	_, _ = rec.Write(body)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}
