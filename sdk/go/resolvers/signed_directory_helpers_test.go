package resolvers_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"sync"

	"google.golang.org/protobuf/encoding/protojson"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// A key directory is served under the Web Bot Auth profile: its own media type,
// and a response signed by the keys it lists, for the authority it was fetched
// from, as WG-01 recommends; a reader does not check that signature. The test
// origins here serve directories built from keys the tests mint, so every minted
// private key is registered by its public half and writeSignedDirectory signs with
// the ones a body lists.

var testDirectoryKeys sync.Map // base64url public key -> ed25519.PrivateKey

// registerDirectoryKey makes priv available to writeSignedDirectory.
func registerDirectoryKey(priv ed25519.PrivateKey) {
	pub := priv.Public().(ed25519.PublicKey)
	testDirectoryKeys.Store(base64.RawURLEncoding.EncodeToString(pub), priv)
}

// directoryResponseWindow is wide enough to contain every injected test clock.
const (
	directoryResponseCreated = int64(1)
	directoryResponseExpires = int64(1) << 40
)

// writeSignedDirectory answers r with body as a key directory: the profile's
// media type and a response signature by each listed key a test registered. A
// listed key nobody registered is left unsigned.
func writeSignedDirectory(w http.ResponseWriter, r *http.Request, body []byte) {
	writeSignedDirectoryWindow(w, r, body, directoryResponseCreated, directoryResponseExpires)
}

// writeSignedDirectoryWindow is writeSignedDirectory with the response signatures'
// window given: a test of the clock a read judges them at signs for a narrow one.
func writeSignedDirectoryWindow(w http.ResponseWriter, r *http.Request, body []byte, created, expires int64) {
	var file forav1.WBAFile
	_ = protojson.UnmarshalOptions{DiscardUnknown: true}.Unmarshal(body, &file)
	var signers []helpers.Signer
	for _, k := range file.GetKeys() {
		v, ok := testDirectoryKeys.Load(k.GetX())
		if !ok {
			continue
		}
		priv := v.(ed25519.PrivateKey)
		tp, err := helpers.Thumbprint(priv.Public().(ed25519.PublicKey))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		s, err := helpers.NewEd25519Signer(tp, priv)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		signers = append(signers, s)
	}
	if len(signers) > 0 {
		sig, err := helpers.SignDirectoryResponse(r.Context(), r.Host, body, signers,
			helpers.DirectoryResponseWindow{Created: created, Expires: expires})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		sig.Apply(w.Header())
	}
	w.Header().Set("Content-Type", resolvers.WBADirectoryMediaType)
	_, _ = w.Write(body)
}

// writeDirectoryWithWrongDigest answers r as writeSignedDirectory does, but with a
// Content-Digest that does not match the body: the response signatures cover a
// digest of some other bytes, so no listed key can be checked against what was
// served.
func writeDirectoryWithWrongDigest(w http.ResponseWriter, r *http.Request, body []byte) {
	writeDirectoryWithHeader(w, r, body, "Content-Digest", helpers.ContentDigest([]byte("some other body")))
}

// writeDirectoryAsJWKSet answers r as writeSignedDirectory does, but under the JWK Set
// media type instead of the profile's.
func writeDirectoryAsJWKSet(w http.ResponseWriter, r *http.Request, body []byte) {
	writeDirectoryWithHeader(w, r, body, "Content-Type", "application/jwk-set+json")
}

// writeDirectoryWithHeader answers r as writeSignedDirectory does, with the header name
// replaced by value after the response was signed.
func writeDirectoryWithHeader(w http.ResponseWriter, r *http.Request, body []byte, name, value string) {
	rec := httptest.NewRecorder()
	writeSignedDirectory(rec, r, body)
	for k, v := range rec.Header() {
		w.Header()[k] = v
	}
	w.Header().Set(name, value)
	_, _ = w.Write(rec.Body.Bytes())
}
