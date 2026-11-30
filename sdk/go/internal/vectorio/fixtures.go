package vectorio

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
)

// The agent the SDK tests sign as: the host that names it as a requester, the
// directory that publishes its key, the keyid it signs under when the test does not
// sign under a thumbprint, and its requester id.
const (
	AgentHost        = "agent.test"
	AgentDirectory   = "https://" + AgentHost
	AgentKeyID       = "agent.v1"
	AgentRequesterID = "agent-1"
)

// The Exchange the SDK tests address: its host and its origin.
const (
	ExchangeHost = "exchange.example"
	ExchangeURL  = "https://" + ExchangeHost
)

// CorpusExchangeHost is another Exchange: the one the offer-verify, wire-canonical
// and multisig-chain corpora record, which their emitters keep writing.
const CorpusExchangeHost = "exchange.example.com"

// SeedKey is the Ed25519 key pair the hex-encoded seed seedHex derives. It fails tb
// when seedHex is not hex.
func SeedKey(tb testing.TB, seedHex string) (ed25519.PrivateKey, ed25519.PublicKey) {
	tb.Helper()
	seed, err := hex.DecodeString(seedHex)
	if err != nil {
		tb.Fatalf("decode seed %q: %v", seedHex, err)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return priv, priv.Public().(ed25519.PublicKey)
}

// FreshSigner is a fresh Ed25519 key, from generate, signing under the RFC 7638
// thumbprint generate gives as its keyid: the signer newSigner builds over it, that
// keyid, and the key. The caller passes helpers.GenerateKey and
// helpers.NewEd25519Signer; vectorio cannot import helpers, whose tests import
// vectorio. It fails tb when either returns an error.
func FreshSigner[S any](
	tb testing.TB,
	generate func() (ed25519.PrivateKey, string, error),
	newSigner func(string, ed25519.PrivateKey) (S, error),
) (S, string, ed25519.PrivateKey) {
	tb.Helper()
	priv, keyID, err := generate()
	if err != nil {
		tb.Fatalf("generate key: %v", err)
	}
	signer, err := newSigner(keyID, priv)
	if err != nil {
		tb.Fatalf("new signer: %v", err)
	}
	return signer, keyID, priv
}

// TransactionRequest is the request the acceptance tests of more than one package
// build: requester r, idempotency key key, and one item per offer, in order. A nil
// offer is an item that carries no offer.
func TransactionRequest(r *forav1.Requester, key string, offers ...*forav1.Offer) *forav1.TransactionRequest {
	req := &forav1.TransactionRequest{Requester: r, IdempotencyKey: key}
	for _, o := range offers {
		req.Items = append(req.Items, &forav1.TransactionItem{Offer: o})
	}
	return req
}

// ReasonProjection names the typed reason a detail carries the way the error-detail
// corpora record it: field is the name of the ErrorDetail `reason` oneof member that is
// set, and enum is the name of reason, the value helpers.Reason read out of that member.
// Both are "" when reason is nil. The member name is read off the descriptor, so a
// reason family added to the contract is projected under its own name.
func ReasonProjection(detail *forav1.ErrorDetail, reason any) (field, enum string, err error) {
	if reason == nil {
		return "", "", nil
	}
	named, ok := reason.(fmt.Stringer)
	if !ok {
		return "", "", fmt.Errorf("typed reason %T does not name itself", reason)
	}
	m := detail.ProtoReflect()
	od := m.Descriptor().Oneofs().ByName("reason")
	if od == nil {
		return "", "", errors.New("ErrorDetail has no `reason` oneof")
	}
	fd := m.WhichOneof(od)
	if fd == nil {
		return "", "", errors.New("the `reason` oneof is unset on a detail that named a reason")
	}
	return string(fd.Name()), named.String(), nil
}
