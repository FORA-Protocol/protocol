// Package keylen refuses an Ed25519 key of the wrong size, with one message, for the
// signers and verifiers that take a raw key. crypto/ed25519 panics on one.
package keylen

import (
	"crypto/ed25519"
	"fmt"
)

// Private refuses priv unless it is ed25519.PrivateKeySize bytes.
func Private(priv ed25519.PrivateKey) error {
	return check("private", ed25519.PrivateKeySize, len(priv))
}

// Public refuses pub unless it is ed25519.PublicKeySize bytes.
func Public(pub ed25519.PublicKey) error {
	return check("public", ed25519.PublicKeySize, len(pub))
}

func check(half string, want, got int) error {
	if got != want {
		return fmt.Errorf("helpers: ed25519 %s key must be %d bytes, got %d", half, want, got)
	}
	return nil
}
