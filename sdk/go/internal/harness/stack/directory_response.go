package stack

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

// A key directory's response as the Web Bot Auth profile serves it: its own media type,
// and a response signed by the keys it lists, for the authority it was fetched from, as
// WG-01 recommends; an SDK reader does not check that signature. The test origins serve
// directories built from keys the tests mint, so a test registers each minted private
// key by its public half (RegisterDirectoryKey), and a response is signed with the
// registered keys its body lists.

var directoryKeys sync.Map // base64url public key -> ed25519.PrivateKey

// RegisterDirectoryKey makes priv sign the response of every served key directory that
// lists its public half (NewDirectoryResponse).
func RegisterDirectoryKey(priv ed25519.PrivateKey) {
	pub := priv.Public().(ed25519.PublicKey)
	directoryKeys.Store(base64.RawURLEncoding.EncodeToString(pub), priv)
}

// The window of a response signature: wide enough to contain every test clock.
const (
	directoryResponseCreated = int64(1)
	directoryResponseExpires = int64(1) << 40
)

// DirectoryFault is what a served key directory's response gets wrong, or
// DirectorySigned for nothing.
type DirectoryFault int

const (
	// DirectorySigned is signed by each listed key a test registered, for the authority
	// it is served under, over the wide window.
	DirectorySigned DirectoryFault = iota
	// DirectoryUnsigned carries no response signature.
	DirectoryUnsigned
	// DirectoryStale is signed over a window that ended an hour before the instant the
	// response is judged at.
	DirectoryStale
	// DirectoryOtherAuthority is signed for OtherAuthority, not the authority it is
	// served under.
	DirectoryOtherAuthority
	// DirectoryWrongDigest is signed, with a Content-Digest of other bytes than the
	// body, so no signature can be checked against what was served.
	DirectoryWrongDigest
	// DirectoryJWKSetMediaType is signed, under the JWK Set media type instead of the
	// profile's.
	DirectoryJWKSetMediaType
)

// String names f in a test's failure.
func (f DirectoryFault) String() string {
	return [...]string{"signed", "unsigned", "stale", "another authority", "a wrong digest", "the JWK Set media type"}[f]
}

// OtherAuthority is the authority a DirectoryOtherAuthority response is signed for: not
// the one it is served under.
const OtherAuthority = "elsewhere.example"

// jwkSetMediaType is the JWK Set media type, which a key directory is not served under.
const jwkSetMediaType = "application/jwk-set+json"

// DirectoryResponse is a key directory's response as a test origin serves it under
// Authority: its header and body.
type DirectoryResponse struct {
	Authority string
	Header    http.Header
	Body      []byte
	// at is the instant the response is judged at.
	at time.Time
}

// NewDirectoryResponse is body served as a key directory under authority: the profile's
// media type, and a response signature by each listed key a test registered, except for
// what fault changes. at is the instant a verifier judges the response at. It fails tb
// unless the response carries fault at that instant, so a fixture that stopped
// producing its fault fails the test that serves it.
func NewDirectoryResponse(
	tb testing.TB, authority string, body []byte, fault DirectoryFault, at time.Time,
) DirectoryResponse {
	tb.Helper()
	signedFor, created, expires := authority, directoryResponseCreated, directoryResponseExpires
	switch fault {
	case DirectoryStale:
		created, expires = at.Add(-2*time.Hour).Unix(), at.Add(-time.Hour).Unix()
	case DirectoryOtherAuthority:
		signedFor = OtherAuthority
	}
	h := http.Header{}
	if fault != DirectoryUnsigned {
		sig, err := helpers.SignDirectoryResponse(tb.Context(), signedFor, body, registeredSigners(tb, body),
			helpers.DirectoryResponseWindow{Created: created, Expires: expires})
		if err != nil {
			tb.Fatalf("sign the directory response: %v", err)
		}
		sig.Apply(h)
	}
	h.Set("Content-Type", resolvers.WBADirectoryMediaType)
	switch fault {
	case DirectoryWrongDigest:
		h.Set("Content-Digest", helpers.ContentDigest([]byte("some other body")))
	case DirectoryJWKSetMediaType:
		h.Set("Content-Type", jwkSetMediaType)
	}
	d := DirectoryResponse{Authority: authority, Header: h, Body: body, at: at}
	if !faultChecks[fault](tb, d) {
		tb.Fatalf("the served directory response does not carry its fault: %s", fault)
	}
	return d
}

// DirectoryAnswer is the answer that serves body as a key directory under authority,
// with fault, judged at at (NewDirectoryResponse).
func DirectoryAnswer(tb testing.TB, authority string, body []byte, fault DirectoryFault, at time.Time) harness.Answer {
	tb.Helper()
	return NewDirectoryResponse(tb, authority, body, fault, at).Answer()
}

// Answer is the answer that serves d.
func (d DirectoryResponse) Answer() harness.Answer {
	a := harness.Bytes(d.Body)
	for name, values := range d.Header {
		for _, v := range values {
			a = a.WithHeader(name, v)
		}
	}
	return a
}

// SignedBy is the thumbprints of the listed keys whose response signature verifies for
// authority at the instant at, and fails tb when the response does not verify at all.
func (d DirectoryResponse) SignedBy(tb testing.TB, authority string, at time.Time) map[string]bool {
	tb.Helper()
	verified, err := helpers.VerifyDirectoryResponse(authority, d.Header, d.Body, listedKeys(tb, d.Body), at)
	if err != nil {
		tb.Fatalf("the served directory response does not verify at all: %v", err)
	}
	return verified
}

// verifyError is the error helpers.VerifyDirectoryResponse judges d with, for its
// authority at the instant d is judged at.
func (d DirectoryResponse) verifyError(tb testing.TB) error {
	tb.Helper()
	_, err := helpers.VerifyDirectoryResponse(d.Authority, d.Header, d.Body, listedKeys(tb, d.Body), d.at)
	return err
}

// faultChecks tells, for each fault, whether a response carries it, as
// helpers.VerifyDirectoryResponse judges it at the response's instant: a signature by a
// listed key; no response signature at all; one that verifies only at an instant inside
// its window, which ended before that instant; one that verifies only for
// OtherAuthority; a Content-Digest that does not match the body; or a signature under
// the JWK Set media type.
var faultChecks = map[DirectoryFault]func(testing.TB, DirectoryResponse) bool{
	DirectorySigned: func(tb testing.TB, d DirectoryResponse) bool {
		return len(d.SignedBy(tb, d.Authority, d.at)) > 0
	},
	DirectoryUnsigned: func(tb testing.TB, d DirectoryResponse) bool {
		return errors.Is(d.verifyError(tb), helpers.ErrDirectoryResponseUnsigned)
	},
	DirectoryStale: func(tb testing.TB, d DirectoryResponse) bool {
		return len(d.SignedBy(tb, d.Authority, d.at)) == 0 &&
			len(d.SignedBy(tb, d.Authority, d.at.Add(-90*time.Minute))) > 0
	},
	DirectoryOtherAuthority: func(tb testing.TB, d DirectoryResponse) bool {
		return len(d.SignedBy(tb, d.Authority, d.at)) == 0 && len(d.SignedBy(tb, OtherAuthority, d.at)) > 0
	},
	DirectoryWrongDigest: func(tb testing.TB, d DirectoryResponse) bool {
		return errors.Is(d.verifyError(tb), helpers.ErrDigestMismatch)
	},
	DirectoryJWKSetMediaType: func(tb testing.TB, d DirectoryResponse) bool {
		return d.Header.Get("Content-Type") == jwkSetMediaType && len(d.SignedBy(tb, d.Authority, d.at)) > 0
	},
}

// registeredSigners are the signers of the keys body lists that a test registered. It
// fails tb when body lists none.
func registeredSigners(tb testing.TB, body []byte) []helpers.Signer {
	tb.Helper()
	var signers []helpers.Signer
	for _, pub := range listedKeys(tb, body) {
		v, ok := directoryKeys.Load(base64.RawURLEncoding.EncodeToString(pub))
		if !ok {
			continue
		}
		s, err := helpers.NewEd25519Signer(Thumbprint(tb, harness.KeyPair{Public: pub}), v.(ed25519.PrivateKey))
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
