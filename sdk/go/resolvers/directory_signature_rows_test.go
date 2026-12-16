package resolvers_test

// The directory-signature corpus's row type and the resolution each row drives. The
// emitter writes the rows and the replay reads them, so they sit in a file that declares
// no test (ADR-003 rule 5).

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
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

// rowFaults is the fault each row's response carries (stack.NewDirectoryResponse). A
// signed_by_other_key response is signed as a directory is, and its fault is in which
// keys the directory lists and registers (resolveUnderResponseSignature).
var rowFaults = map[string]stack.DirectoryFault{
	responseUnsigned:      stack.DirectoryUnsigned,
	responseStale:         stack.DirectoryStale,
	responseInvalid:       stack.DirectoryOtherAuthority,
	responseSignedByOther: stack.DirectorySigned,
}

// resolveUnderResponseSignature serves the directory v describes and resolves its key
// through v's face, and returns the outcome in the corpus format. Before it resolves, the
// response is checked to carry the fault v names (stack.NewDirectoryResponse), and a
// signed_by_other_key response to be signed by the second key and not by the one
// resolved, so a fixture that stopped producing its fault fails the row.
func resolveUnderResponseSignature(t *testing.T, v directorySignatureVector) string {
	t.Helper()
	fault, ok := rowFaults[v.Response]
	if !ok {
		t.Fatalf("%s: unknown response %q", v.Name, v.Response)
	}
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
	served := stack.NewDirectoryResponse(t, origin.Host, body, fault, wbaAnchor)
	if v.Response == responseSignedByOther {
		verified := served.SignedBy(t, origin.Host, wbaAnchor)
		if !verified[mustThumbprint(t, signer)] || verified[mustThumbprint(t, resolved)] {
			t.Fatalf("%s: the served response is not signed by the second key alone", v.Name)
		}
	}
	origin.Directory(served.Answer())
	return faceOutcome(t, v.Name, v.Face, origin.Peer, resolved)
}
