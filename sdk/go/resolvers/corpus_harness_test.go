package resolvers

// The corpus harness of this package: the outcome a corpus row records, the refused rows
// of the shared address corpus, the URL of a reserved address, a guarded GET that must
// be refused, and the write-or-compare step every emitter ends in. The internal emitters call
// them here, and the external replays through export_test.go, so both test packages
// render and send exactly the same thing.

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// outcomeOf renders err in the one outcome format of a corpus row (ADR-002): "accepted"
// when err carries no refusal token, or "refused:<token>" with the token
// helpers.RefusalReason reads from it.
func outcomeOf(err error) string {
	if reason := helpers.RefusalReason(err); reason != "" {
		return "refused:" + reason
	}
	return "accepted"
}

// reservedURL is the https URL of addr on port. An IPv6 literal is bracketed, and a
// zone in it is written the RFC 6874 way, its "%" escaped as "%25".
func reservedURL(addr, port string) string {
	if strings.Contains(addr, ":") {
		addr = "[" + strings.ReplaceAll(addr, "%", "%25") + "]"
	}
	return "https://" + addr + ":" + port + "/"
}

// guardedGet sends GET url through client and returns the error it fails with; a GET
// that succeeds fails the test.
func guardedGet(t *testing.T, client *http.Client, url string) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		t.Fatalf("build request for %s: %v", url, err)
	}
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatalf("GET %s succeeded; the guard must refuse it", url)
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
	raw, err := os.ReadFile(filepath.Join("testdata", "ssrf-address-vectors.json"))
	if err != nil {
		t.Fatalf("read the address corpus: %v", err)
	}
	var doc struct {
		Vectors []reservedRow `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse the address corpus: %v", err)
	}
	var out []reservedRow
	for _, v := range doc.Vectors {
		if v.Outcome != "accepted" {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		t.Fatal("the address corpus has no reserved row; the replay would assert nothing")
	}
	return out
}

// emitOrCheck is the last step of a corpus emitter in this package. Under
// FORA_UPDATE_VECTORS=1 it rewrites the corpus at path from corpus; otherwise it fails
// the test when the committed file differs from what corpus renders to, so a stale
// corpus fails rather than passes. The bytes (indent, trailing newline, mode) are
// vectorio's, so every corpus that goes through it is written and compared the same
// way. The document-check, license-digest, document-fetch, endpoint-vet,
// content-fetch and resolver-default emitters all end here.
func emitOrCheck(t *testing.T, path string, corpus any) {
	t.Helper()
	if os.Getenv("FORA_UPDATE_VECTORS") == "1" {
		if err := vectorio.Write(path, corpus); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
		return
	}
	stale, err := vectorio.Stale(path, corpus)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if stale {
		t.Fatalf("%s is stale; re-run with FORA_UPDATE_VECTORS=1 to regenerate", path)
	}
}
