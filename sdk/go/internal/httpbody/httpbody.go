// Package httpbody reads a message body into memory. Read and Set serve the faces
// that must see the exact bytes: the signing transport, the pre-signing hook and the
// server's verify seam all compute or check a Content-Digest over them. ReadMax serves
// the readers of a peer's answer, each under its own cap.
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

// ReadMax reads at most limit bytes of r, and one more to tell a longer body from one
// that fits: over reports that r held more than limit, so a reader can refuse the body
// instead of taking a truncated one for whole. body holds what was read, a failed read
// included.
func ReadMax(r io.Reader, limit int64) (body []byte, over bool, err error) {
	body, err = io.ReadAll(io.LimitReader(r, limit+1))
	return body, int64(len(body)) > limit, err
}

// Set makes body the body of req: readable now, readable again through GetBody, and
// matched by ContentLength.
func Set(req *http.Request, body []byte) {
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	req.ContentLength = int64(len(body))
}
