package resolvers_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// A key directory is served under the Web Bot Auth profile: its own media type,
// and a response signed by the keys it lists, for the authority it was fetched
// from, as WG-01 recommends; a reader does not check that signature. The test
// origins here serve directories built from keys the tests mint, so every minted
// private key is registered by its public half and servedDirectory signs with the
// ones a body lists.

var testDirectoryKeys sync.Map // base64url public key -> ed25519.PrivateKey

// registerDirectoryKey makes priv available to servedDirectory.
func registerDirectoryKey(priv ed25519.PrivateKey) {
	pub := priv.Public().(ed25519.PublicKey)
	testDirectoryKeys.Store(base64.RawURLEncoding.EncodeToString(pub), priv)
}

// directoryResponseWindow is wide enough to contain every injected test clock.
const (
	directoryResponseCreated = int64(1)
	directoryResponseExpires = int64(1) << 40
)

// directoryFault is what a served key directory's response gets wrong, or
// directorySigned for nothing.
type directoryFault int

const (
	// directorySigned is signed by each listed key a test registered, for the
	// authority it is served under, over the wide window.
	directorySigned directoryFault = iota
	// directoryUnsigned carries no response signature.
	directoryUnsigned
	// directoryStale is signed over a window that ended an hour before wbaAnchor.
	directoryStale
	// directoryOtherAuthority is signed for otherAuthority, not the one it is
	// served under.
	directoryOtherAuthority
	// directoryWrongDigest is signed, with a Content-Digest of other bytes than the
	// body, so no signature can be checked against what was served.
	directoryWrongDigest
	// directoryJWKSetMediaType is signed, under the JWK Set media type instead of
	// the profile's.
	directoryJWKSetMediaType
)

// String names f in a test's failure.
func (f directoryFault) String() string {
	return [...]string{"signed", "unsigned", "stale", "another authority", "a wrong digest", "the JWK Set media type"}[f]
}

// otherAuthority is the authority a directoryOtherAuthority response is signed for:
// not the one it is served under.
const otherAuthority = "elsewhere.example"

// jwkSetMediaType is the JWK Set media type, which a key directory is not served
// under.
const jwkSetMediaType = "application/jwk-set+json"

// servedDirectory is a key directory's response as a test origin serves it under
// authority: its header and body.
type servedDirectory struct {
	authority string
	header    http.Header
	body      []byte
}

// directoryAnswer is the answer that serves body as a key directory under
// authority, with fault (directoryResponse).
func directoryAnswer(tb testing.TB, authority string, body []byte, fault directoryFault) harness.Answer {
	tb.Helper()
	return directoryResponse(tb, authority, body, fault).answer()
}

// directoryResponse is body served as a key directory under authority: the
// profile's media type, and a response signature by each listed key a test
// registered, except for what fault changes. It fails tb unless the response
// carries fault (carries), so a fixture that stopped producing its fault fails the
// test that serves it.
func directoryResponse(tb testing.TB, authority string, body []byte, fault directoryFault) servedDirectory {
	tb.Helper()
	signedFor, created, expires := authority, directoryResponseCreated, directoryResponseExpires
	switch fault {
	case directoryStale:
		created, expires = wbaAnchor.Add(-2*time.Hour).Unix(), wbaAnchor.Add(-time.Hour).Unix()
	case directoryOtherAuthority:
		signedFor = otherAuthority
	}
	h := http.Header{}
	if fault != directoryUnsigned {
		sig, err := helpers.SignDirectoryResponse(tb.Context(), signedFor, body, registeredSigners(tb, body),
			helpers.DirectoryResponseWindow{Created: created, Expires: expires})
		if err != nil {
			tb.Fatalf("sign the directory response: %v", err)
		}
		sig.Apply(h)
	}
	h.Set("Content-Type", resolvers.WBADirectoryMediaType)
	switch fault {
	case directoryWrongDigest:
		h.Set("Content-Digest", helpers.ContentDigest([]byte("some other body")))
	case directoryJWKSetMediaType:
		h.Set("Content-Type", jwkSetMediaType)
	}
	d := servedDirectory{authority: authority, header: h, body: body}
	d.carries(tb, fault)
	return d
}

// registeredSigners are the signers of the keys body lists that a test registered.
// It fails tb when body lists none.
func registeredSigners(tb testing.TB, body []byte) []helpers.Signer {
	tb.Helper()
	var signers []helpers.Signer
	for _, pub := range listedKeys(tb, body) {
		v, ok := testDirectoryKeys.Load(base64.RawURLEncoding.EncodeToString(pub))
		if !ok {
			continue
		}
		s, err := helpers.NewEd25519Signer(mustThumbprint(tb, pub), v.(ed25519.PrivateKey))
		if err != nil {
			tb.Fatal(err)
		}
		signers = append(signers, s)
	}
	if len(signers) == 0 {
		tb.Fatal("the directory lists no key a test registered, so nothing can sign its response")
	}
	return signers
}

// listedKeys are the Ed25519 keys body lists.
func listedKeys(tb testing.TB, body []byte) []ed25519.PublicKey {
	tb.Helper()
	var file forav1.WBAFile
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, &file); err != nil {
		tb.Fatalf("the directory body does not parse: %v", err)
	}
	keys := make([]ed25519.PublicKey, 0, len(file.GetKeys()))
	for _, k := range file.GetKeys() {
		raw, err := base64.RawURLEncoding.DecodeString(k.GetX())
		if err != nil {
			tb.Fatalf("a listed key's x does not decode: %v", err)
		}
		keys = append(keys, ed25519.PublicKey(raw))
	}
	return keys
}

// answer is the answer that serves d.
func (d servedDirectory) answer() harness.Answer {
	a := harness.Bytes(d.body)
	for name, values := range d.header {
		for _, v := range values {
			a = a.WithHeader(name, v)
		}
	}
	return a
}

// carries fails tb unless d carries fault (faultChecks).
func (d servedDirectory) carries(tb testing.TB, fault directoryFault) {
	tb.Helper()
	if !faultChecks[fault](tb, d) {
		tb.Fatalf("the served directory response does not carry its fault: %s", fault)
	}
}

// faultChecks tells, for each fault, whether a response carries it, as
// helpers.VerifyDirectoryResponse judges it at wbaAnchor: a signature by a listed key;
// no response signature at all; one that verifies only at an instant inside its
// window, which ended before the clock; one that verifies only for otherAuthority; a
// Content-Digest that does not match the body; or a signature under the JWK Set media
// type.
var faultChecks = map[directoryFault]func(testing.TB, servedDirectory) bool{
	directorySigned: func(tb testing.TB, d servedDirectory) bool {
		return len(d.signedBy(tb, d.authority, wbaAnchor)) > 0
	},
	directoryUnsigned: func(tb testing.TB, d servedDirectory) bool {
		return errors.Is(d.verifyError(tb), helpers.ErrDirectoryResponseUnsigned)
	},
	directoryStale: func(tb testing.TB, d servedDirectory) bool {
		return len(d.signedBy(tb, d.authority, wbaAnchor)) == 0 &&
			len(d.signedBy(tb, d.authority, wbaAnchor.Add(-90*time.Minute))) > 0
	},
	directoryOtherAuthority: func(tb testing.TB, d servedDirectory) bool {
		return len(d.signedBy(tb, d.authority, wbaAnchor)) == 0 && len(d.signedBy(tb, otherAuthority, wbaAnchor)) > 0
	},
	directoryWrongDigest: func(tb testing.TB, d servedDirectory) bool {
		return errors.Is(d.verifyError(tb), helpers.ErrDigestMismatch)
	},
	directoryJWKSetMediaType: func(tb testing.TB, d servedDirectory) bool {
		return d.header.Get("Content-Type") == jwkSetMediaType && len(d.signedBy(tb, d.authority, wbaAnchor)) > 0
	},
}

// verifyError is the error helpers.VerifyDirectoryResponse judges d with, for its
// authority at wbaAnchor.
func (d servedDirectory) verifyError(tb testing.TB) error {
	tb.Helper()
	_, err := helpers.VerifyDirectoryResponse(d.authority, d.header, d.body, listedKeys(tb, d.body), wbaAnchor)
	return err
}

// signedBy is the thumbprints of the listed keys whose response signature verifies
// for authority at the instant at, and fails tb when the response does not verify at
// all.
func (d servedDirectory) signedBy(tb testing.TB, authority string, at time.Time) map[string]bool {
	tb.Helper()
	verified, err := helpers.VerifyDirectoryResponse(authority, d.header, d.body, listedKeys(tb, d.body), at)
	if err != nil {
		tb.Fatalf("the served directory response does not verify at all: %v", err)
	}
	return verified
}
