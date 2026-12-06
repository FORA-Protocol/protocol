package helpers_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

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

// TestSignDirectoryResponse_reproducesTheDocumentedExample signs the page's
// directory response and requires its exact headers, then verifies it.
func TestSignDirectoryResponse_reproducesTheDocumentedExample(t *testing.T) {
	signer, pub := seedSigner(t, vectorio.RFC8037SeedHex)
	got, err := helpers.SignDirectoryResponse(context.Background(), vectorio.DocAgentHost,
		[]byte(vectorio.DocDirectoryBody), []helpers.Signer{signer},
		helpers.DirectoryResponseWindow{Created: 1790812200, Expires: 1790815800})
	if err != nil {
		t.Fatal(err)
	}
	want := helpers.DirectoryResponseSignature{
		ContentDigest: "sha-256=:790zBSpytdqSLeC++/y/q72IapdMYR4jZR2Fh6mUBLs=:",
		SignatureInput: `sig1=("@authority";req "content-digest");created=1790812200;expires=1790815800;` +
			`keyid="kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";alg="ed25519";tag="http-message-signatures-directory"`,
		Signature: "sig1=:SNFe3M2pICeaejohTpUXWW670ZQlOzSTUfCY7noxMcupP/auNzVakY8LR4mqzKfJAXOFL2IX6X3uURyGdMbEAg==:",
	}
	if got != want {
		t.Fatalf("directory response\n got %+v\nwant %+v", got, want)
	}
	h := http.Header{}
	got.Apply(h)
	verified, err := helpers.VerifyDirectoryResponse(vectorio.DocAgentHost, h, []byte(vectorio.DocDirectoryBody),
		[]ed25519.PublicKey{pub}, time.Unix(1790812300, 0))
	if err != nil || !verified[signer.KeyID()] {
		t.Fatalf("verify: %v %v", verified, err)
	}
}

// TestVerifyDirectoryResponse_judgesEachSignature: a response signature is
// accepted only for the authority it was made for, inside its window, with the
// directory tag, and only for a key the body lists. A body that does not match its
// Content-Digest, or a response carrying no signature, fails as a whole.
func TestVerifyDirectoryResponse_judgesEachSignature(t *testing.T) {
	signer, pub := seedSigner(t, vectorio.RFC8037SeedHex)
	body := []byte(vectorio.DocDirectoryBody)
	sign := func(authority string, created, expires int64) http.Header {
		t.Helper()
		d, err := helpers.SignDirectoryResponse(
			context.Background(),
			authority,
			body,
			[]helpers.Signer{signer},
			helpers.DirectoryResponseWindow{Created: created, Expires: expires},
		)
		if err != nil {
			t.Fatal(err)
		}
		h := http.Header{}
		d.Apply(h)
		return h
	}
	now := time.Unix(1790812300, 0)
	keys := []ed25519.PublicKey{pub}
	const host = vectorio.DocAgentHost
	fresh := sign(host, 1790812200, 1790815800)
	unsigned := http.Header{"Content-Digest": {helpers.ContentDigest(body)}}
	for _, tc := range []struct {
		name      string
		authority string
		header    http.Header
		keys      []ed25519.PublicKey
		body      []byte
		want      bool
		wantErr   error
	}{
		{"valid", host, fresh, keys, body, true, nil},
		{"authority compared case-insensitively", strings.ToUpper(host), fresh, keys, body, true, nil},
		{"signed for another host", host, sign("evil.example", 1790812200, 1790815800), keys, body, false, nil},
		{"expired", host, sign(host, 1790800000, 1790810000), keys, body, false, nil},
		{"created in the future", host, sign(host, 1790822200, 1790825800), keys, body, false, nil},
		{"key not listed", host, fresh, nil, body, false, nil},
		{"body changed", host, fresh, keys, append([]byte("x"), body...), false, helpers.ErrDigestMismatch},
		{"unsigned", host, unsigned, keys, body, false, helpers.ErrDirectoryResponseUnsigned},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verified, err := helpers.VerifyDirectoryResponse(tc.authority, tc.header, tc.body, tc.keys, now)
			if !errors.Is(err, tc.wantErr) || (tc.wantErr == nil && err != nil) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}
			if verified[signer.KeyID()] != tc.want {
				t.Fatalf("verified = %v, want key verified %v", verified, tc.want)
			}
		})
	}
}

// TestVerifyDirectoryResponse_eachKeySignsForItself: with two listed keys, a
// response signed by only one verifies only that one.
func TestVerifyDirectoryResponse_eachKeySignsForItself(t *testing.T) {
	a, aPub := seedSigner(t, vectorio.RFC8037SeedHex)
	bPriv, _ := harness.Key(t, "helpers/TestVerifyDirectoryResponse_eachKeySignsForItself/1").Pair()
	bPub := bPriv.Public().(ed25519.PublicKey)
	body := []byte(`{"keys":[]}`)
	d, err := helpers.SignDirectoryResponse(
		context.Background(),
		harness.AgentHost,
		body,
		[]helpers.Signer{a},
		helpers.DirectoryResponseWindow{Created: 1790812200, Expires: 1790815800},
	)
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	d.Apply(h)
	verified, err := helpers.VerifyDirectoryResponse(
		harness.AgentHost,
		h,
		body,
		[]ed25519.PublicKey{aPub, bPub},
		time.Unix(1790812300, 0),
	)
	if err != nil {
		t.Fatal(err)
	}
	bTP, _ := helpers.Thumbprint(bPub)
	if !verified[a.KeyID()] || verified[bTP] {
		t.Fatalf("verified = %v, want only the signing key", verified)
	}
}
