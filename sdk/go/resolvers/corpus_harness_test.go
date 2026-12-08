package resolvers

// The corpus harness of this package: the refused rows of the shared address corpus, the
// URL of a reserved address, and a guarded GET that must be refused, sent as every test
// of this package sends a GET (harness.Status). The internal emitters call them here, and
// the external replays through export_test.go, so both test packages send exactly the same
// thing. A row's outcome is written and read with vectorio's Outcome
// and Accepted, and every emitter ends in vectorio.Require.

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// reservedURL is the https URL of addr on port. An IPv6 literal is bracketed, and a
// zone in it is written the RFC 6874 way, its "%" escaped as "%25".
func reservedURL(addr, port string) string {
	if strings.Contains(addr, ":") {
		addr = "[" + strings.ReplaceAll(addr, "%", "%25") + "]"
	}
	return "https://" + addr + ":" + port + "/"
}

// guardedGet sends GET url through client and returns the error it fails with; a GET that
// is answered fails the test.
func guardedGet(t *testing.T, client harness.Doer, url string) error {
	t.Helper()
	status, err := harness.Status(t, client, url)
	if err == nil {
		t.Fatalf("GET %s was answered %d; the guard must refuse it", url, status)
	}
	return err
}

// reservedRow is one refused row of the shared address corpus.
type reservedRow struct {
	Addr    string `json:"addr"`
	Outcome string `json:"outcome"`
}

// reservedRows returns every refused row of the shared address corpus.
func reservedRows(t *testing.T) []reservedRow {
	t.Helper()
	var doc struct {
		Vectors []reservedRow `json:"vectors"`
	}
	if err := vectorio.Load(filepath.Join("testdata", "ssrf-address-vectors.json"), &doc); err != nil {
		t.Fatalf("the address corpus: %v", err)
	}
	var out []reservedRow
	for _, v := range doc.Vectors {
		if v.Outcome != vectorio.Accepted {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		t.Fatal("the address corpus has no reserved row; the replay would assert nothing")
	}
	return out
}

// RefusalBeforeDial is the reason token of a refusal that stopped a request before it was
// dialled, "" for a call that dialled, whatever it then failed with. The verdict a document
// read reaches on what the peer answered (not found, unavailable, the wrong media type, a
// digest that does not match) carries a token too, but only after a dial.
func RefusalBeforeDial(err error) string {
	switch reason := helpers.RefusalReason(err); reason {
	case "document_not_found", "document_unavailable", "media_type_refused", "digest_mismatch",
		"endpoint_refused", "unsupported_manifest_version", "strict_violation":
		return ""
	default:
		return reason
	}
}
