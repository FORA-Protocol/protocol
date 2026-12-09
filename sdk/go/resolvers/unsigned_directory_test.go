package resolvers_test

// A key directory is read whether or not the response that served it is signed:
// WG-01 Appendix B.1 lets a verifier use a key it resolved from the directory itself
// whether or not the response carries valid proof, so no reader consults the response
// signatures or the Content-Digest. Each face that reads a directory is driven
// against each state such a response can be in. The key a case reads is listed
// first, and no response signature by it holds; the case shows that the directory
// was fetched, then that a request the key signed verifies under the key the face
// returned.

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// directoryState is a response a directory listing key, and another key after it,
// is served in.
type directoryState struct {
	key   harness.KeyPair
	write func(http.ResponseWriter, *http.Request, []byte)
}

// directoryStates are the response states a reader accepts. Only the second
// serves the key unregistered, so that another listed key signs the response
// and this one does not.
func directoryStates(t *testing.T) map[string]directoryState {
	t.Helper()
	registered, _ := newSigningKey("unsigned-states-key", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
	signs := harness.KeyPair{Private: registered, Public: registered.Public().(ed25519.PublicKey)}
	unregistered := harness.Key(t, "unsigned-states-unregistered")
	return map[string]directoryState{
		"no signature headers":                    {signs, writeUnsignedDirectory},
		"another listed key signed, this one not": {unregistered, writeSignedDirectory},
		"a signature over another body":           {signs, writeDirectorySignedOverAnotherBody},
		"a signature whose window has passed":     {signs, writeSignedDirectoryPastWindow},
		"signature headers that do not parse":     {signs, writeDirectoryWithUnparsedSignature},
		"a Content-Digest that does not match":    {signs, writeDirectoryWithWrongDigest},
	}
}

// writeSignedDirectoryPastWindow answers as writeSignedDirectory does, signed for a
// window long before the clock every reader of these tests reads.
func writeSignedDirectoryPastWindow(w http.ResponseWriter, r *http.Request, body []byte) {
	writeSignedDirectoryWindow(w, r, body, 1_000_000_000, 1_000_000_060)
}

// writeDirectoryWithUnparsedSignature answers as writeSignedDirectory does, with a
// Signature-Input that does not parse.
func writeDirectoryWithUnparsedSignature(w http.ResponseWriter, r *http.Request, body []byte) {
	writeDirectoryWithHeader(w, r, body, "Signature-Input", "sig1=(((")
}

// directoryReader reads the directory srv serves through one face and returns the
// key it hands out for key.
type directoryReader func(t *testing.T, srv *harness.Peer, key harness.KeyPair) (ed25519.PublicKey, error)

// directoryReaders are the faces that read a key directory.
func directoryReaders() map[string]directoryReader {
	return map[string]directoryReader{
		"WBAKeyResolver": func(t *testing.T, srv *harness.Peer, key harness.KeyPair) (ed25519.PublicKey, error) {
			ctx := helpers.WithSignatureAgent(context.Background(), srv.URL)
			return wbaResolver(srv.Trust).Resolve(ctx, stack.Thumbprint(t, key))
		},
		"CachedOfferKeyResolver": func(_ *testing.T, srv *harness.Peer, _ harness.KeyPair) (ed25519.PublicKey, error) {
			r := resolvers.NewCachedOfferKeyResolver(resolvers.CachedOfferKeyResolverConfig{
				RootCAs: srv.Trust, Now: func() time.Time { return wbaAnchor },
			})
			return r.Resolve(context.Background(), srv.Host)
		},
		"ReadWBADirectory": func(_ *testing.T, srv *harness.Peer, _ harness.KeyPair) (ed25519.PublicKey, error) {
			doc, err := resolvers.ReadWBADirectory(context.Background(), srv.Host, reading(srv))
			if err != nil {
				return nil, err
			}
			return resolvers.ActiveEd25519Key(doc.Message, wbaAnchor)
		},
	}
}

func TestEveryDirectoryReaderReadsAKeyNoResponseSignatureHolds(t *testing.T) {
	t.Parallel()
	_, other := activeWindowJWK("unsigned-states-other")
	for state, st := range directoryStates(t) {
		body := marshalWBA(harness.JWK(st.key.Public, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour)), other)
		for face, read := range directoryReaders() {
			t.Run(face+"/"+state, func(t *testing.T) {
				t.Parallel()
				srv := harness.NewPeer(t)
				srv.Handle(resolvers.WBADirectoryPath, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					st.write(w, r, body)
				}))
				got, err := read(t, srv, st.key)
				if paths := srv.Paths(); len(paths) != 1 || paths[0] != resolvers.WBADirectoryPath {
					t.Fatalf("the peer received %v, want one read of the directory", paths)
				}
				if err != nil {
					t.Fatalf("%s refuses the directory: %v", face, err)
				}
				requireSignsVerifiably(t, st.key, srv.URL, got)
			})
		}
	}
}

// requireSignsVerifiably signs a request with key, naming the directory at
// directory, and requires it to verify under pub, the key a face handed out.
func requireSignsVerifiably(t *testing.T, key harness.KeyPair, directory string, pub ed25519.PublicKey) {
	t.Helper()
	signer, _ := stack.Signer(t, key)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, vectorio.ExchangeURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"q":1}`)
	created := wbaAnchor.Unix()
	if err := helpers.SignRequest(context.Background(), req, body, signer,
		helpers.SignOptions{Created: created, Expires: created + 60, SignatureAgent: directory}); err != nil {
		t.Fatal(err)
	}
	if _, err := helpers.VerifyRequest(req, body, pub, helpers.VerifyOptions{Now: wbaAnchor}); err != nil {
		t.Fatalf("a request the key signed does not verify under the key handed out: %v", err)
	}
}
