// Package httpbody reads a message body into memory and seats it again, for the
// faces that must see the exact bytes: the signing transport, the pre-signing hook
// and the server's verify seam all compute or check a Content-Digest over them.
package httpbody

import (
	"bytes"
	"io"
	"net/http"
)

// Read reads body to its end and closes it, a failed read included. A nil body and
// http.NoBody read as no bytes.
func Read(body io.ReadCloser) ([]byte, error) {
	if body == nil || body == http.NoBody {
		return nil, nil
	}
	defer func() { _ = body.Close() }()
	return io.ReadAll(body)
}

// Set makes body the body of req: readable now, readable again through GetBody, and
// matched by ContentLength.
func Set(req *http.Request, body []byte) {
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	req.ContentLength = int64(len(body))
}
