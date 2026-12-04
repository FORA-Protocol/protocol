package harness

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
)

// Request is one request a peer received.
type Request struct {
	Method string
	Path   string
	// RawQuery is the URL's query, without the question mark.
	RawQuery string
	// Headers holds each header line, its name lowercased, sorted by name.
	Headers []Field
	// Body is the request body.
	Body []byte
}

func newRequest(r *http.Request, body []byte) Request {
	req := Request{Method: r.Method, Path: r.URL.Path, RawQuery: r.URL.RawQuery, Body: body}
	for name, values := range r.Header {
		for _, v := range values {
			req.Headers = append(req.Headers, Field{strings.ToLower(name), v})
		}
	}
	slices.SortStableFunc(req.Headers, func(a, b Field) int { return strings.Compare(a.Name, b.Name) })
	return req
}

// Header returns the first value of the header name (case-blind), and whether the
// request carried it.
func (r Request) Header(name string) (string, bool) {
	for _, f := range r.Headers {
		if strings.EqualFold(f.Name, name) {
			return f.Value, true
		}
	}
	return "", false
}

// Get returns the first value of the header name (case-blind), or "" when the request
// carried none. Header tells an absent field from an empty one.
func (r Request) Get(name string) string {
	v, _ := r.Header(name)
	return v
}

// JSON decodes the body into v.
func (r Request) JSON(v any) error { return json.Unmarshal(r.Body, v) }
