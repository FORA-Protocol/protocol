package connectserver_test

// The raw POST and the oversize body that the read-limit and refusal tests send.

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// postRaw sends bytes straight at a procedure of target, bypassing the Connect client, so
// the test controls the body size exactly. Unsigned on purpose: the raw-body bound must
// bite before verification can, which is the whole point of where it sits.
func postRaw(t *testing.T, target harness.Target, procedure string, body []byte) harness.Reply {
	t.Helper()
	req, err := http.NewRequestWithContext(
		t.Context(), http.MethodPost, target.URLFor(procedure), bytes.NewReader(body))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connect-Protocol-Version", "1")
	return target.Do(t, req)
}

// oversizeJSON builds a syntactically valid PushResources body of at least n bytes.
func oversizeJSON(n int) []byte {
	return fmt.Appendf(nil,
		`{"ver":%q,"exchange":%q,"tenant_id":"t","entries":[{"domain":"publisher.test","path":"/%s"}]}`,
		helpers.ProtocolVersion, vectorio.ExchangeHost, strings.Repeat("a", n))
}
