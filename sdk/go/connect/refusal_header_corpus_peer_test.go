//go:build peernet

package connect_test

// Go replay of the refusal-header corpus (refusal-header-vectors.json).
//
// The corpus is the cross-language contract for which failures carry the header fields of
// the answer that produced them, so Go replays the committed rows too rather than only
// emitting them: each row's own answer is served again and the real client must carry
// exactly what the row records.

import (
	"net/http"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

func TestPeerRefusalHeaderCorpusReplay(t *testing.T) {
	var doc struct {
		Refusals []refusalHeaderVector `json:"refusals"`
	}
	if err := vectorio.Load(refusalHeaderVectorsPath, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Refusals) == 0 {
		t.Fatalf("%s carries no vectors — the replay would assert nothing", refusalHeaderVectorsPath)
	}
	for _, row := range doc.Refusals {
		t.Run(row.Name, func(t *testing.T) { assertRefusalHeaderRow(t, row) })
	}
	for _, want := range missingRefusalHeaderCoverage(doc.Refusals) {
		t.Errorf("the corpus has no %s row", want)
	}
}

// assertRefusalHeaderRow serves the row's own answer again and checks that the real
// client carries exactly what the row records.
func assertRefusalHeaderRow(t *testing.T, row refusalHeaderVector) {
	t.Helper()
	cerr := refusalHeaderFailure(t, row)
	if len(row.Carried) == 0 {
		if len(cerr.Header) != 0 {
			t.Errorf("carries %v, want no field at all", cerr.Header)
		}
	} else {
		if cerr.Status != row.Status {
			t.Errorf("status = %d, want %d", cerr.Status, row.Status)
		}
		for name, want := range row.Carried {
			if got := fieldValue(cerr.Header, name); got != want {
				t.Errorf("%s = %q, want %q", name, got, want)
			}
		}
	}
	if got := refusalHeaderKind(row, cerr); got != row.Kind {
		t.Errorf("kind = %q, want %q", got, row.Kind)
	}
	if _, hint := refusalHeaderOutcome(row, cerr); hint != row.Hint {
		t.Errorf("hint = %+v, want %+v", hint, row.Hint)
	}
}

// refusalHeaderCoverage names the sorts of row the corpus must hold: both outcomes on
// both legs, or it pins half a rule; a strict row whose kind strict decoding decides,
// or the replay never sees the option matter; and a discovery hint.
var refusalHeaderCoverage = []string{
	"rpc carried", "rpc empty", "content carried", "content empty", "strict malformed", "hint",
}

// missingRefusalHeaderCoverage returns the sorts of row in refusalHeaderCoverage that
// none of rows is.
func missingRefusalHeaderCoverage(rows []refusalHeaderVector) []string {
	seen := map[string]bool{}
	for _, row := range rows {
		seen[row.Leg+map[bool]string{true: " carried", false: " empty"}[len(row.Carried) > 0]] = true
		seen["strict malformed"] = seen["strict malformed"] || (row.Strict && row.Kind == "malformed")
		seen["hint"] = seen["hint"] || (row.Status == http.StatusForbidden && row.Hint.ExchangeState == "valid")
	}
	var missing []string
	for _, want := range refusalHeaderCoverage {
		if !seen[want] {
			missing = append(missing, want)
		}
	}
	return missing
}
