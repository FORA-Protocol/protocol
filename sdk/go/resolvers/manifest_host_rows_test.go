package resolvers_test

// The manifest-host corpus's row type and the read each row drives. The emitter writes the
// rows and the replay reads them, so they sit in a file that declares no test (ADR-003
// rule 5).

import (
	"context"
	"net/url"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// manifestHostCorpus is the corpus file: its note and its rows.
type manifestHostCorpus struct {
	Note    string               `json:"note"`
	Vectors []manifestHostVector `json:"vectors"`
}

// manifestHostVector is one host handed to a face that reads a document at a well-known
// path of that host, the host the read dialled, and the read's outcome.
type manifestHostVector struct {
	Name string `json:"name"`
	// Face is the host face, by the name hostFaces gives it.
	Face string `json:"face"`
	// Host is the value the face is handed.
	Host string `json:"host"`
	// Path is the well-known path of the document the face reads: /.well-known/fora.json,
	// or the WBA key directory's path for the directory reader.
	Path string `json:"path"`
	// ExpectedHost is the host of the one URL the read dialled; "" when it dialled nothing.
	ExpectedHost string `json:"expected_host"`
	// Outcome is "accepted" when the read dialled https://expected_host followed by Path, or
	// "refused:<token>" with the token of the refusal it answered before dialling.
	Outcome string `json:"outcome"`
}

// hostFacePaths is the well-known path of the document each face of the corpus reads.
var hostFacePaths = map[string]string{
	faceManifestReader:   helpers.WellKnownPath,
	faceEndpointResolver: helpers.WellKnownPath,
	faceRequirements:     helpers.WellKnownPath,
	faceDirectoryReader:  resolvers.WBADirectoryPath,
}

// driveManifestHostRead hands host to face through a recording client, which dials
// nothing and answers every request with an empty body, and returns the row it produced.
// An accepted read fails later, on the empty body, which no row observes.
func driveManifestHostRead(t *testing.T, name, face, host string) manifestHostVector {
	t.Helper()
	var rec harness.Recorder
	own := harness.Supply(t, harness.Target{}, true, harness.Recording(&rec, harness.Bytes(nil)))
	err := hostFaces[face](context.Background(), host, faceOptions{own: own})
	v := manifestHostVector{Name: name, Face: face, Host: host, Path: hostFacePaths[face], Outcome: vectorio.Accepted}
	switch urls := rec.URLs(); len(urls) {
	case 0:
		if err == nil {
			t.Fatalf("%s: the read dialled nothing and answered no error", name)
		}
		v.Outcome = vectorio.OutcomeOf(t, name, err, helpers.RefusalReason)
	case 1:
		u, perr := url.Parse(urls[0])
		if perr != nil {
			t.Fatalf("%s: parse the dialled URL %q: %v", name, urls[0], perr)
		}
		if u.Scheme != "https" || u.Path != v.Path {
			t.Fatalf("%s: the read dialled %q, not the https %s of a host", name, urls[0], v.Path)
		}
		v.ExpectedHost = u.Host
	default:
		t.Fatalf("%s: the read dialled %v, at most one request was expected", name, urls)
	}
	return v
}
