package harness

import (
	"bytes"
	"net/http"
	"testing"
)

// Replay builds the request that sends r again to the origin base (a Target's URL): the
// same method, path, query, header fields and body. A test edits the header of the
// request before it sends it, to change one field of what a peer received. It fails tb
// when the request cannot be built.
func (r Request) Replay(tb testing.TB, base string) *http.Request {
	tb.Helper()
	url := base + r.Path
	if r.RawQuery != "" {
		url += "?" + r.RawQuery
	}
	req, err := http.NewRequestWithContext(tb.Context(), r.Method, url, bytes.NewReader(r.Body))
	if err != nil {
		tb.Fatalf("harness: replay %s %s: %v", r.Method, url, err)
	}
	for _, f := range r.Headers {
		req.Header.Add(f.Name, f.Value)
	}
	return req
}
