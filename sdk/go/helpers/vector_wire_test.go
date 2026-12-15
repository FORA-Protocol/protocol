package helpers

// The request a verify vector's wire columns describe. The columns are declared once,
// in vectorio (VerifyWire), where the replays of every package read them; this file
// gives them the name the emitters of this package use, and rebuilds the request.

import (
	"encoding/hex"
	"net/http"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// vectorWire is the request a verify vector carries on the wire (vectorio.VerifyWire).
type vectorWire = vectorio.VerifyWire

// signedWire is the wire columns of the signed request req with body: its first
// Authorization line and its signature headers.
func signedWire(req *http.Request, body []byte) vectorWire {
	return vectorWire{
		Method: req.Method, URL: req.URL.String(), BodyHex: hex.EncodeToString(body),
		Authorization:  req.Header.Values("Authorization")[0],
		SignatureAgent: req.Header.Get(SignatureAgentHeader),
		ContentDigest:  req.Header.Get("Content-Digest"),
		SignatureInput: req.Header.Get("Signature-Input"),
		Signature:      req.Header.Get("Signature"),
	}
}

// wireRequest rebuilds the request w describes, exactly as a replay does
// (VerifyWire.Request), and returns its body too. name labels a failure.
func wireRequest(t *testing.T, w vectorWire, name string) (*http.Request, []byte) {
	t.Helper()
	req, body, err := w.Request()
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return req, body
}
