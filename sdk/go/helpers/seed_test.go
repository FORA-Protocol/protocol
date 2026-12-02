package helpers

// The deterministic key seeds that the vector generators and the token minter
// (delegation_sign_test.go) derive their Ed25519 keys from.

import "crypto/ed25519"

// fixedSeed returns a deterministic 32-byte Ed25519 seed: byte i = (b+i) mod 256.
func fixedSeed(b byte) []byte {
	s := make([]byte, ed25519.SeedSize)
	for i := range s {
		s[i] = byte(int(b) + i)
	}
	return s
}
