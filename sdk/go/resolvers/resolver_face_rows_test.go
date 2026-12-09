package resolvers_test

// What the corpora that serve a key directory and resolve its key share: the resolver face
// a row names, the outcome of resolving through it, and the replay of a corpus file's rows.
// The revocation-evaluation and directory-signature rows use them, so they sit in a file
// that declares no test (ADR-003 rule 5).

import (
	"context"
	"crypto/ed25519"
	"path/filepath"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// The resolver faces a directory-reading row names: wba_key_resolver resolves a request
// signer's key, and offer_key_resolver an Exchange's offer-signing key.
const (
	faceWBAKey   = "wba_key_resolver"
	faceOfferKey = "offer_key_resolver"
)

// faceOutcome resolves pub, a key the directory origin serves lists, through face at
// wbaAnchor, and returns the outcome in the corpus format (faceVerdict).
func faceOutcome(t *testing.T, name, face string, origin *harness.Peer, pub ed25519.PublicKey) string {
	t.Helper()
	now := wbaAnchor
	got, err := faceResolver(t, face, origin, pub, &now)()
	return faceVerdict(t, name, pub, got, err)
}

// faceResolver returns a resolve of pub, a key the directory origin serves lists, through
// one resolver of face that reads its time off now, so a caller can resolve again with
// the same resolver after moving the clock.
func faceResolver(
	t *testing.T, face string, origin *harness.Peer, pub ed25519.PublicKey, now *time.Time,
) func() (ed25519.PublicKey, error) {
	t.Helper()
	ctx := context.Background()
	switch face {
	case faceWBAKey:
		r := wbaResolverTTL(origin.Trust, 0, func() time.Time { return *now })
		ctx = helpers.WithSignatureAgent(ctx, origin.URL)
		tp := mustThumbprint(t, pub)
		return func() (ed25519.PublicKey, error) { return r.Resolve(ctx, tp) }
	case faceOfferKey:
		r := offerKeyResolver(origin.Trust, time.Minute, now)
		return func() (ed25519.PublicKey, error) { return r.Resolve(ctx, origin.Host) }
	}
	t.Fatalf("face %q is neither resolver", face)
	return nil
}

// faceVerdict is the outcome in the corpus format of a resolve that handed out got or
// failed with err. A key handed out must be pub, and a refusal must carry a token.
func faceVerdict(t *testing.T, name string, pub, got ed25519.PublicKey, err error) string {
	t.Helper()
	if err == nil {
		if !pub.Equal(got) {
			t.Fatalf("%s: the resolver handed out %x, not the listed key", name, got)
		}
		return vectorio.Accepted
	}
	if helpers.RefusalReason(err) == "" {
		t.Fatalf("%s: the resolver failed with no refusal token: %v", name, err)
	}
	return vectorio.Outcome(helpers.RefusalReason(err))
}

// faceRow is what replayFaceRows reads of a row: its name, which the pointer carries,
// and the outcome it records.
type faceRow interface {
	rowName() string
	rowOutcome() string
}

// replayFaceRows replays the rows of the corpus id in testdata/file through resolve,
// one subtest per row named by its pointer, and fails a row whose outcome differs.
func replayFaceRows[V faceRow](t *testing.T, id, file string, resolve func(*testing.T, V) string) {
	t.Helper()
	var doc struct {
		Vectors []V `json:"vectors"`
	}
	path := filepath.Join("testdata", file)
	if err := vectorio.Load(path, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Vectors) == 0 {
		t.Fatalf("%s carries no vectors — the replay would assert nothing", path)
	}
	for _, v := range doc.Vectors {
		t.Run(vectorio.Pointer(id, v.rowName()), func(t *testing.T) {
			if got := resolve(t, v); got != v.rowOutcome() {
				t.Fatalf("%s resolved as %s, the row records %s", v.rowName(), got, v.rowOutcome())
			}
		})
	}
}

// emitFaceRows is an emitter's body: it resolves each case through resolve, fails one
// whose outcome differs from the outcome the case was written with, and requires
// testdata/file to hold the cases under note (vectorio.Require).
func emitFaceRows[V faceRow](t *testing.T, file, note string, cases []V, resolve func(*testing.T, V) string) {
	t.Helper()
	for _, c := range cases {
		var got string
		t.Run(c.rowName(), func(t *testing.T) { got = resolve(t, c) })
		if got != c.rowOutcome() {
			t.Fatalf("%s: the Go oracle gave %q, intended %q", c.rowName(), got, c.rowOutcome())
		}
	}
	vectorio.Require(t, filepath.Join("testdata", file), map[string]any{"note": note, "vectors": cases})
}
