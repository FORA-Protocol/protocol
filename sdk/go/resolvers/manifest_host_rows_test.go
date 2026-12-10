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
)

// manifestHostCorpus is the corpus file: its note and its rows.
type manifestHostCorpus struct {
	Note    string               `json:"note"`
	Vectors []manifestHostVector `json:"vectors"`
}

// manifestHostVector is one host handed to a face that reads /.well-known/fora.json, the
// host the read dialled, and the read's outcome.
type manifestHostVector struct {
	Name string `json:"name"`
	// Face is the host face, by the name hostFaces gives it.
	Face string `json:"face"`
	// Host is the value the face is handed.
	Host string `json:"host"`
	// ExpectedHost is the host of the one URL the read dialled; "" when it dialled nothing.
	ExpectedHost string `json:"expected_host"`
	// Outcome is "accepted" when the read dialled https://expected_host/.well-known/fora.json,
	// or "refused:<token>" with the token of the refusal it answered before dialling.
	Outcome string `json:"outcome"`
}

// driveManifestHostRead hands host to face through a recording client, which dials
// nothing and answers every request with an empty body, and returns the row it produced.
// An accepted read fails later, on the empty body, which no row observes.
func driveManifestHostRead(t *testing.T, name, face, host string) manifestHostVector {
	t.Helper()
	var rec harness.Recorder
	own := harness.Supply(t, harness.Target{}, true, harness.Recording(&rec, harness.Bytes(nil)))
	err := hostFaces[face](context.Background(), host, faceOptions{own: own})
	v := manifestHostVector{Name: name, Face: face, Host: host, Outcome: vectorio.Accepted}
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
		if u.Scheme != "https" || u.Path != helpers.WellKnownPath {
			t.Fatalf("%s: the read dialled %q, not the https fora.json of a host", name, urls[0])
		}
		v.ExpectedHost = u.Host
	default:
		t.Fatalf("%s: the read dialled %v, at most one request was expected", name, urls)
	}
	return v
}
