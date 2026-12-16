package resolvers_test

// The document-fetch corpus's row type and the read each row drives. The emitter writes
// the rows and the replay reads them, so they sit in a file that declares no test
// (ADR-003 rule 5).

import (
	"context"
	"net/http"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// The reads a row names. key_directory and document drive the shared GET with the
// redirect policy of a key-directory read (none) and of a license document read (up to
// five); manifest and revocation_list drive the public readers of /.well-known/fora.json
// and of a revocation list, which profile 1.1 reads with no redirect.
const (
	readKeyDirectory   = "key_directory"
	readDocument       = "document"
	readManifest       = "manifest"
	readRevocationList = "revocation_list"
)

// documentFetchReads is every read a row may name, each of which the corpus has a
// control for.
var documentFetchReads = []string{readKeyDirectory, readDocument, readManifest, readRevocationList}

// movedPath is where a manifest or revocation-list row's redirect points: the peer serves
// the same document there, so a read that followed the redirect would read it, and the
// redirect is the row's one fault.
const movedPath = "/moved"

// documentFetchVector is one answer to a document read and what the read reports.
type documentFetchVector struct {
	Name string `json:"name"`
	// The read: key_directory, document, manifest or revocation_list.
	Read string `json:"read"`
	// The status the server answered with.
	Status int `json:"status"`
	// The Location it answered with, "" when it sent none.
	Location string `json:"location"`
	// What the read reports: "accepted", or "refused:" and document_not_found,
	// redirect_refused or document_unavailable.
	Outcome string `json:"outcome"`
}

// readDocumentAnswer serves v's answer and reads it as v's read does, through the
// client the readers build by default.
func readDocumentAnswer(t *testing.T, v documentFetchVector) error {
	t.Helper()
	ctx := context.Background()
	peer := harness.NewPeer(t)
	answer := harness.Bytes(nil).WithStatus(v.Status)
	if v.Location != "" {
		answer = answer.WithHeader("Location", v.Location)
	}
	switch v.Read {
	case readKeyDirectory, readDocument:
		peer.Answer(answer)
		read := resolvers.FetchDocumentForTest
		if v.Read == readKeyDirectory {
			read = resolvers.FetchDocumentNoRedirectForTest
		}
		_, err := read(ctx, resolvers.GuardedClientForTest(peer.Trust), peer.URL+"/document")
		return err
	case readManifest:
		servePublished(peer, helpers.WellKnownPath, v.Status, answer, harness.JSON(stack.ManifestDoc("", nil)))
		_, err := resolvers.ReadManifest(ctx, peer.Host, reading(peer))
		return err
	case readRevocationList:
		servePublished(peer, stack.RevocationPath, v.Status, answer, harness.Bytes(marshalRevocation(wbaAnchor)))
		_, err := resolvers.ReadRevocationList(ctx, peer.URL+stack.RevocationPath, reading(peer))
		return err
	default:
		t.Fatalf("%s: read %q is none of %v", v.Name, v.Read, documentFetchReads)
		return nil
	}
}

// servePublished serves doc at path when status is 200, and otherwise answers path with
// answer and serves doc at movedPath, where a redirect row's Location points.
func servePublished(peer *harness.Peer, path string, status int, answer, doc harness.Answer) {
	if status == http.StatusOK {
		peer.Route(path, doc)
		return
	}
	peer.Route(path, answer)
	peer.Route(movedPath, doc)
}
