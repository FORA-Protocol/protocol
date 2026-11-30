package resolvers

// The corpus harness of this package: the outcome a corpus row records, the URL of a
// reserved address and a guarded GET that must be refused. The internal emitters call
// them here, and the external replays through export_test.go, so both test packages
// render and send exactly the same thing.

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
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
