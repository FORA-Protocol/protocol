package resolvers

// The document-fetch corpus's row type and the read each row drives. The emitter writes
// the rows and the replay reads them, so they sit in a file that declares no test
// (ADR-003 rule 5).

import (
	"context"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

// documentFetchVector is one answer to a document read and what the read reports.
type documentFetchVector struct {
	Name string `json:"name"`
	// "key_directory" for a read that refuses every redirect, "document" for one
	// that may follow them.
	Read string `json:"read"`
	// The status the server answered with.
	Status int `json:"status"`
	// The Location it answered with, "" when it sent none.
	Location string `json:"location"`
	// What the read reports: "accepted", or "refused:" and document_not_found,
	// redirect_refused or directory_unavailable.
	Outcome string `json:"outcome"`
}

// readDocumentAnswer serves v's answer and reads it as v's read does, through the
// client the readers build by default.
func readDocumentAnswer(t *testing.T, v documentFetchVector) error {
	t.Helper()
	peer := harness.NewPeer(t)
	answer := harness.Bytes(nil).WithStatus(v.Status)
	if v.Location != "" {
		answer = answer.WithHeader("Location", v.Location)
	}
	peer.Answer(answer)
	read := fetchDocument
	if v.Read == "key_directory" {
		read = fetchDocumentNoRedirect
	}
	_, err := read(context.Background(), guardedClient(peer.Trust), peer.URL+"/document")
	return err
}
