package resolvers

// The corpus harness of this package: the refused rows of the shared address corpus, the
// URL of a reserved address, and a guarded GET that must be refused. The internal emitters
// call them here, and the external replays through export_test.go, so both test packages
// send exactly the same thing. A row's outcome is written and read with vectorio's Outcome
// and Accepted, and every emitter ends in vectorio.Require.

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
