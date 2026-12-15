package helpers

// The request a verify vector's wire columns describe. The columns are declared once,
// in vectorio (VerifyWire), where the replays of every package read them; this file
// gives them the name the emitters of this package use.

import (
	"encoding/hex"
	"net/http"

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
