package helpers_test

// The signers, times, directory origins and signed requests that the signature tests share.

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

// mustSigner is a signer over a fresh Ed25519 key, under keyID, with the key's public
// and private halves.
func mustSigner(t *testing.T, keyID string) (helpers.Signer, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	k := harness.Key(t, "append-"+keyID)
	s := stack.SignerUnder(t, k, keyID)
	return s, k.Public, k.Private
}

const (
	tCreated = int64(1700000000)
	tExpires = int64(1700000300)
)

var tNow = time.Unix(1700000100, 0) // inside [created, expires]

// tAgent and tBroker are the key-directory origins the fixtures sign as.
const (
	tAgent  = "https://agent.example"
	tBroker = "https://broker.example"
)

func signFixture(t *testing.T, body []byte, mutate func(*http.Request)) (*http.Request, ed25519.PublicKey) {
	t.Helper()
	signer, pub, _ := mustSigner(t, harness.AgentKeyID)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
		"https://exchange.example/fora.v1.ExchangeService/Execute",
		strings.NewReader(string(body)),
	)
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(req)
	}
	if err := helpers.SignRequest(context.Background(), req, body, signer,
		helpers.SignOptions{Created: tCreated, Expires: tExpires, SignatureAgent: tAgent}); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	return req, pub
}

// signerFor rebuilds the keypair a vector was produced with.
func signerFor(t *testing.T, seedHex, keyID string) (helpers.Signer, ed25519.PublicKey) {
	t.Helper()
	priv, pub := harness.KeyFromSeed(t, seedHex).Pair()
	signer, err := helpers.NewEd25519Signer(keyID, priv)
	if err != nil {
		t.Fatalf("build signer: %v", err)
	}
	return signer, pub
}

// seedSigner is a signer over the key the hex seed seedHex derives, under the key's
// RFC 7638 thumbprint, and the key's public half.
func seedSigner(t *testing.T, seedHex string) (helpers.Signer, ed25519.PublicKey) {
	t.Helper()
	_, pub := harness.KeyFromSeed(t, seedHex).Pair()
	tp, err := helpers.Thumbprint(pub)
	if err != nil {
		t.Fatal(err)
	}
	return signerFor(t, seedHex, tp)
}
