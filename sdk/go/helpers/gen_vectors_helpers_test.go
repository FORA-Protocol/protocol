package helpers

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// popVector is a row of the pop corpus, which the Go replays in helpers_test read too.
type popVector = vectorio.PopRow

// acceptanceRefusalOutcome returns the outcome of an acceptance row that every face of the
// row refused: each error in faces, keyed by the face's name, must match want and carry the
// reason token the first one carries, which the outcome records.
func acceptanceRefusalOutcome(t *testing.T, row string, want error, faces map[string]error) string {
	t.Helper()
	token := ""
	for _, err := range faces {
		token = RefusalReason(err)
		break
	}
	for face, err := range faces {
		if !errors.Is(err, want) || token == "" || RefusalReason(err) != token {
			t.Fatalf("%s: %s = %v, want %v with the token %q", row, face, err, want, token)
		}
	}
	return vectorio.Outcome(token)
}

// corpusOutcome is the corpus outcome of err, what the oracle answered for the row at
// pointer: "accepted" for nil, else "refused:" and the RefusalReason token. A refusal
// that carries no token fails t, because no row can state it.
func corpusOutcome(t *testing.T, pointer string, err error) string {
	t.Helper()
	reason := RefusalReason(err)
	if err != nil && reason == "" {
		t.Fatalf("%s: refused without a reason token: %v", pointer, err)
	}
	return vectorio.Outcome(reason)
}

// popMemberRefusal is the token of the member rule behind a delivery proof's
// bad_signature_agent refusal, which PoPError.Err carries; "" for any other refusal.
func popMemberRefusal(perr *PoPError) string {
	if perr.Reason != PoPBadSignatureAgent {
		return ""
	}
	return RefusalReason(perr.Err)
}

func b64urlNoPad(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// sigAlg says what a hand-signed vector puts in its alg signature parameter. The
// zero value is what every shipped signer sends, so a case that does not set it
// emits the same bytes as before.
type sigAlg int

const (
	algShipped sigAlg = iota // alg="ed25519"
	algOmitted               // no alg parameter at all: the key decides the algorithm
	algEmpty                 // alg="", present but naming nothing
	algOther                 // alg="rsa-pss-sha512", an algorithm an Ed25519 key cannot use
)

// innerWithAlg renders p's Signature-Input inner list with the alg parameter a
// says. renderParamsTail leaves out an empty Alg, so the empty case is spliced in
// right after keyid, where the parameter order puts alg.
func innerWithAlg(p sigParams, a sigAlg) string {
	switch a {
	case algOmitted:
		p.Alg = ""
	case algEmpty:
		p.Alg = ""
		keyid := fmt.Sprintf(";keyid=%q", p.KeyID)
		return strings.Replace(signatureInputInner(p), keyid, keyid+`;alg=""`, 1)
	case algOther:
		p.Alg = "rsa-pss-sha512"
	default:
		p.Alg = AlgEd25519
	}
	return signatureInputInner(p)
}

func mustB64URL(s string) []byte {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// seedThumbprint is the RFC 7638 thumbprint of the key seed derives: the keyid a
// Web Bot Auth signature names.
func seedThumbprint(t *testing.T, seed []byte) string {
	t.Helper()
	_, pub := harness.KeyFromSeedBytes(seed).Pair()
	return mustThumbprint(t, pub)
}

// acceptanceSeedHex is the fixed seed shared with the app's committed
// testdata/acceptance-vectors.json; its raw bytes are the
// signer seed for every acceptance vector.
const acceptanceSeedHex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return b
}
