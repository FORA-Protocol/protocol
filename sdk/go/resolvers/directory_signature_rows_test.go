package resolvers_test

// The directory-signature corpus's row type and the resolution each row drives. The
// emitter writes the rows and the replay reads them, so they sit in a file that declares
// no test (ADR-003 rule 5).

import (
	"crypto/ed25519"
	"net/http"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// directorySignatureVector is one key directory served with a response signature a
// verifier does not check, and whether a resolver hands out the key it lists.
type directorySignatureVector struct {
	Name string `json:"name"`
	// Face is the resolver that reads the directory: wba_key_resolver or
	// offer_key_resolver, as in the revocation-evaluation corpus.
	Face string `json:"face"`
	// Response is how the directory's response is signed: unsigned, with no response
	// signature; stale_signature, signed by the listed key for a window that ended an
	// hour before the resolver's clock; invalid_signature, signed by the listed key for
	// another authority, so the signature does not verify for the one it is served under;
	// or signed_by_other_key, where the directory lists a second key after the one
	// resolved, and only that second key signed the response.
	Response string `json:"response"`
	// Outcome is accepted: the resolver hands out the key the directory lists.
	Outcome string `json:"outcome"`
}

func (v directorySignatureVector) rowName() string    { return v.Name }
func (v directorySignatureVector) rowOutcome() string { return v.Outcome }

const (
	responseUnsigned      = "unsigned"
	responseStale         = "stale_signature"
	responseInvalid       = "invalid_signature"
	responseSignedByOther = "signed_by_other_key"
)

// otherAuthority is the authority an invalid_signature response is signed for: not the
// one it is served under.
const otherAuthority = "elsewhere.example"

// resolveUnderResponseSignature serves the directory v describes and resolves its key
// through v's face, and returns the outcome in the corpus format.
func resolveUnderResponseSignature(t *testing.T, v directorySignatureVector) string {
	t.Helper()
	pub, jwk := activeWindowJWK("directory-signature")
	body := marshalWBA(jwk)
	if v.Response == responseSignedByOther {
		// The key resolved signs nothing and is listed first, so the offer face, which
		// takes the first active key, resolves it too.
		priv, unsigned := newUnsignedKey("directory-signature-unsigned",
			wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
		pub, body = priv.Public().(ed25519.PublicKey), marshalWBA(unsigned, jwk)
	}
	origin := harness.NewPeer(t)
	origin.Handle(resolvers.WBADirectoryPath, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch v.Response {
		case responseUnsigned:
			w.Header().Set("Content-Type", resolvers.WBADirectoryMediaType)
			_, _ = w.Write(body)
		case responseStale:
			writeSignedDirectoryWindow(w, r, body,
				wbaAnchor.Add(-2*time.Hour).Unix(), wbaAnchor.Add(-time.Hour).Unix())
		case responseInvalid:
			elsewhere := r.Clone(r.Context())
			elsewhere.Host = otherAuthority
			writeSignedDirectory(w, elsewhere, body)
		case responseSignedByOther:
			writeSignedDirectory(w, r, body)
		default:
			http.Error(w, "unknown response "+v.Response, http.StatusInternalServerError)
		}
	}))

	return faceOutcome(t, v.Name, v.Face, origin, pub)
}
