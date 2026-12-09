package resolvers_test

// The directory-signature corpus's row type and the resolution each row drives. The
// emitter writes the rows and the replay reads them, so they sit in a file that declares
// no test (ADR-003 rule 5).

import (
	"crypto/ed25519"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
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
// through v's face, and returns the outcome in the corpus format. Before it resolves, it
// checks that the response carries the fault v names (servedDirectory.carries), so a fixture that
// stopped signing, or signed for the authority it serves under, fails the row.
func resolveUnderResponseSignature(t *testing.T, v directorySignatureVector) string {
	t.Helper()
	signer, jwk := activeWindowJWK("directory-signature")
	resolved, body := signer, marshalWBA(jwk)
	if v.Response == responseSignedByOther {
		// The key resolved signs nothing and is listed first, so the offer face, which
		// takes the first active key, resolves it too.
		priv, unsigned := newUnsignedKey("directory-signature-unsigned",
			wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
		resolved, body = priv.Public().(ed25519.PublicKey), marshalWBA(unsigned, jwk)
	}
	origin := stack.NewOrigin(t)
	authority, created, expires := origin.Host, directoryResponseCreated, directoryResponseExpires
	switch v.Response {
	case responseUnsigned:
	case responseStale:
		created, expires = wbaAnchor.Add(-2*time.Hour).Unix(), wbaAnchor.Add(-time.Hour).Unix()
	case responseInvalid:
		authority = otherAuthority
	case responseSignedByOther:
	default:
		t.Fatalf("%s: unknown response %q", v.Name, v.Response)
	}
	h := http.Header{"Content-Type": {resolvers.WBADirectoryMediaType}}
	if v.Response != responseUnsigned {
		var err error
		if h, err = signedDirectoryHeader(t.Context(), authority, body, created, expires); err != nil {
			t.Fatalf("%s: sign the directory response: %v", v.Name, err)
		}
	}
	served := servedDirectory{authority: origin.Host, header: h, body: body, signer: signer, resolved: resolved}
	served.carries(t, v)
	origin.Directory(answerOf(h, body))
	return faceOutcome(t, v.Name, v.Face, origin.Peer, resolved)
}

// servedDirectory is the response a row serves under authority: its header and body,
// the listed key that signs it (signer) and the key the row resolves (resolved).
type servedDirectory struct {
	authority        string
	header           http.Header
	body             []byte
	signer, resolved ed25519.PublicKey
}

// carries fails t unless the response carries the fault v names, as
// helpers.VerifyDirectoryResponse judges it at the row's clock: no response signature
// at all; a signature by signer that verifies only at an instant inside its window,
// which ended before the clock; one by signer that verifies only for another authority;
// or one by signer and none by resolved.
func (d servedDirectory) carries(t *testing.T, v directorySignatureVector) {
	t.Helper()
	byKey, byResolved := mustThumbprint(t, d.signer), mustThumbprint(t, d.resolved)
	var ok bool
	switch v.Response {
	case responseUnsigned:
		_, err := helpers.VerifyDirectoryResponse(d.authority, d.header, d.body, d.keys(), wbaAnchor)
		ok = errors.Is(err, helpers.ErrDirectoryResponseUnsigned)
	case responseStale:
		ok = len(d.signedBy(t, d.authority, wbaAnchor)) == 0 &&
			d.signedBy(t, d.authority, wbaAnchor.Add(-90*time.Minute))[byKey]
	case responseInvalid:
		ok = len(d.signedBy(t, d.authority, wbaAnchor)) == 0 && d.signedBy(t, otherAuthority, wbaAnchor)[byKey]
	case responseSignedByOther:
		verified := d.signedBy(t, d.authority, wbaAnchor)
		ok = verified[byKey] && !verified[byResolved]
	}
	if !ok {
		t.Fatalf("%s: the served response does not carry the fault %s", v.Name, v.Response)
	}
}

// keys are the keys the directory lists.
func (d servedDirectory) keys() []ed25519.PublicKey {
	if d.resolved.Equal(d.signer) {
		return []ed25519.PublicKey{d.signer}
	}
	return []ed25519.PublicKey{d.signer, d.resolved}
}

// signedBy is the thumbprints of the listed keys whose response signature verifies for
// authority at the instant at, and fails t when the response does not verify at all.
func (d servedDirectory) signedBy(t *testing.T, authority string, at time.Time) map[string]bool {
	t.Helper()
	verified, err := helpers.VerifyDirectoryResponse(authority, d.header, d.body, d.keys(), at)
	if err != nil {
		t.Fatalf("the served response does not verify at all: %v", err)
	}
	return verified
}
