package harness

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"
)

// KeyPair is an Ed25519 key. The SDK's own functions derive the rest from it: the
// thumbprint (helpers.Thumbprint) and the signer (helpers.NewEd25519Signer).
type KeyPair struct {
	Seed    []byte
	Private ed25519.PrivateKey
	Public  ed25519.PublicKey
}

// Key returns the key of name. It seeds from the SHA-256 of name, so two names never
// share a key and one name is the same key in every test and every run.
func Key(tb testing.TB, name string) KeyPair {
	tb.Helper()
	seed := sha256.Sum256([]byte(name))
	return KeyFromSeedBytes(seed[:])
}

// Pair returns the private and the public half, for a call that takes both.
func (k KeyPair) Pair() (ed25519.PrivateKey, ed25519.PublicKey) { return k.Private, k.Public }

// KeyFromSeed returns the key the hex-encoded seed derives, for a corpus row that pins
// a key. It fails tb when seedHex is not hex.
func KeyFromSeed(tb testing.TB, seedHex string) KeyPair {
	tb.Helper()
	seed, err := decodeSeed(seedHex)
	if err != nil {
		tb.Fatalf("harness: %v", err)
	}
	return KeyFromSeedBytes(seed)
}

// KeyFromSeedBytes returns the key seed derives, for a caller that holds no testing.TB
// (a package variable). It panics when seed is not 32 bytes.
func KeyFromSeedBytes(seed []byte) KeyPair {
	if len(seed) != ed25519.SeedSize {
		panic(fmt.Sprintf("harness: seed is %d bytes, want %d", len(seed), ed25519.SeedSize))
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return KeyPair{Seed: seed, Private: priv, Public: priv.Public().(ed25519.PublicKey)}
}

// SeedBytes returns the seed the hex constant seedHex encodes, for a caller that holds
// no testing.TB. It panics when seedHex is not hex.
func SeedBytes(seedHex string) []byte {
	seed, err := decodeSeed(seedHex)
	if err != nil {
		panic(fmt.Sprintf("harness: %v", err))
	}
	return seed
}

// LowOrderKey returns the encoding of the Ed25519 identity point (y = 1, sign bit
// clear), a point of low order: a public key no SDK accepts, with the reason
// low_order_key.
func LowOrderKey() ed25519.PublicKey {
	k := make(ed25519.PublicKey, ed25519.PublicKeySize)
	k[0] = 1
	return k
}

func decodeSeed(seedHex string) ([]byte, error) {
	seed, err := hex.DecodeString(seedHex)
	if err != nil {
		return nil, fmt.Errorf("decode seed %q: %w", seedHex, err)
	}
	return seed, nil
}
