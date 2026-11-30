package helpers

// The request a verify vector's wire columns describe, rebuilt in one place for every
// emitter and replay in this package and, through export_test.go, its external tests.

import (
	"context"
	"encoding/hex"
	"maps"
	"net/http"
	"slices"
	"testing"
)

// vectorWire is the request a verify vector carries on the wire: the scalar header
// columns, the entitlement token, the covered names it does NOT carry, and the extra
// field lines added beside the base ones.
type vectorWire struct {
	Method         string `json:"method"`
	URL            string `json:"url"`
	BodyHex        string `json:"body_hex"`
	Authorization  string `json:"authorization"`
	SignatureAgent string `json:"signature_agent"`
	ContentDigest  string `json:"content_digest"`
	SignatureInput string `json:"signature_input"`
	Signature      string `json:"signature"`
	// Entitlement, when non-empty, is set as the X-Entitlement-Token header.
	Entitlement string `json:"entitlement,omitempty"`
	// OmitHeaders are deleted after the base headers are set: absent is not empty.
	OmitHeaders []string `json:"omit_headers,omitempty"`
	// ExtraHeaders are added after the base ones, beside them under the same name.
	ExtraHeaders map[string]string `json:"extra_headers,omitempty"`
}

// request rebuilds the request w describes, exactly as a replay does, and returns
// its body too. name labels a failure.
func (w vectorWire) request(t *testing.T, name string) (*http.Request, []byte) {
	t.Helper()
	body, err := hex.DecodeString(w.BodyHex)
	if err != nil {
		t.Fatalf("%s: decode body: %v", name, err)
	}
	req, err := http.NewRequestWithContext(context.Background(), w.Method, w.URL, nil)
	if err != nil {
		t.Fatalf("%s: new request: %v", name, err)
	}
	req.Header.Set("Content-Digest", w.ContentDigest)
	req.Header.Set("Authorization", w.Authorization)
	req.Header.Set(SignatureAgentHeader, w.SignatureAgent)
	req.Header.Set("Signature-Input", w.SignatureInput)
	req.Header.Set("Signature", w.Signature)
	if w.Entitlement != "" {
		req.Header.Set(entitlementHeader, w.Entitlement)
	}
	for _, h := range w.OmitHeaders {
		req.Header.Del(h)
	}
	// Add, not Set: an extra line lands BESIDE the base one under the same covered
	// name. Sorted so a rebuilt request is deterministic; map iteration is not.
	for _, h := range slices.Sorted(maps.Keys(w.ExtraHeaders)) {
		req.Header.Add(h, w.ExtraHeaders[h])
	}
	return req, body
}
