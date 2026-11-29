package helpers

import (
	"context"
	"encoding/hex"
	"net/http"
	"testing"
)

// vectorRequest decodes the body of the vector called name and builds its request,
// with no header set.
func vectorRequest(t *testing.T, name, method, url, bodyHex string) (*http.Request, []byte) {
	t.Helper()
	body, err := hex.DecodeString(bodyHex)
	if err != nil {
		t.Fatalf("%s: decode body: %v", name, err)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, url, nil)
	if err != nil {
		t.Fatalf("%s: new request: %v", name, err)
	}
	return req, body
}
