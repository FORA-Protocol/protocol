// Package nonce mints the nonce of an RFC 9421 signature, the one the signing
// transport puts on every request signature and the client puts on every delivery
// fetch proof.
package nonce

import (
	"crypto/rand"
	"encoding/base64"
)

// size is the entropy per nonce: 64 bytes, 86 base64url characters. 64 bytes is the
// length the Web Bot Auth test vectors use, and widely deployed WBA verifiers refuse
// a nonce of any other length.
const size = 64

// New returns a fresh random nonce, base64url without padding. Since Go 1.24
// crypto/rand.Read never returns an error: on entropy failure it crashes the
// process. That is the intended fail-closed behavior: a missing or predictable nonce
// must never be sent.
func New() string {
	b := make([]byte, size)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
