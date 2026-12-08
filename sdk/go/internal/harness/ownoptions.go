package harness

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// OwnOption changes the client OwnClient returns, for a user's client that misbehaves.
type OwnOption func(*http.Client)

// PanickingTransport makes the client's transport panic with value on every request,
// standing in for an application-supplied client that misbehaves.
func PanickingTransport(value any) OwnOption {
	return func(c *http.Client) { c.Transport = panicking{value: value} }
}

type panicking struct{ value any }

func (p panicking) RoundTrip(*http.Request) (*http.Response, error) { panic(p.value) }

// Recorder holds the URL of every request a client built with Recording sent.
type Recorder struct {
	mu   sync.Mutex
	urls []string
}

// URLs returns the URL of each request, in the order the client sent them.
func (r *Recorder) URLs() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.urls...)
}

// Recording makes the client's transport dial nothing: it records each request's URL in
// rec and answers every request with a. A request the client refuses to build never
// reaches it, so the record is what the client chose to send.
func Recording(rec *Recorder, a Answer) OwnOption {
	return func(c *http.Client) { c.Transport = &recording{rec: rec, answer: a} }
}

type recording struct {
	rec    *Recorder
	answer Answer
}

func (t *recording) RoundTrip(req *http.Request) (*http.Response, error) {
	t.rec.mu.Lock()
	t.rec.urls = append(t.rec.urls, req.URL.String())
	t.rec.mu.Unlock()
	w := httptest.NewRecorder()
	t.answer.serve(w, req)
	resp := w.Result()
	resp.Request = req
	return resp, nil
}

// Supplied is the choice a table row makes between the SDK's default client and one the
// caller supplies: its Client is nil for a row that supplies none.
type Supplied struct{ client *http.Client }

// Supply returns the client of OwnClient when supply is true, and no client otherwise.
func Supply(tb testing.TB, t Target, supply bool, opts ...OwnOption) Supplied {
	tb.Helper()
	if !supply {
		return Supplied{}
	}
	return Supplied{client: OwnClient(tb, t, opts...)}
}

// Client returns the supplied client, or nil when the row supplies none.
func (s Supplied) Client() *http.Client { return s.client }
