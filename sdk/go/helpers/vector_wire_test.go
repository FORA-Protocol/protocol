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
	// Entitlement, when non-empty, is set as the X-Entitlement-Token request
	// header. The neg_entitlement_uncovered case carries it WITHOUT the signature
	// covering x-entitlement-token, so a conformant server-verify must reject an
	// unsigned entitlement claim (enforceEntitlementCoverage). Format-neutral: the
	// token value stands in for any JWT/opaque capability token.
	Entitlement string `json:"entitlement,omitempty"`
	// OmitHeaders names the header fields the request does NOT carry, deleted after
	// the base ones are set. ABSENT is not EMPTY: the base is rebuilt from the
	// request that ARRIVED, so a covered name with no field line under it cannot be
	// reconstructed at all, while an empty one reconstructs to the empty value the
	// signer bound. It also pins the REJECT PRECEDENCE of a multi-signature request:
	// the missing header is found while a signature's base is rebuilt, after the hop
	// budget and the coverage check, so a request that is over budget or covers
	// incompletely keeps ITS reason.
	OmitHeaders []string `json:"omit_headers,omitempty"`
	// ExtraHeaders are field lines ADDED after the base ones, never replacing them.
	// A second line under a covered name joins with ", " before the base is rebuilt,
	// which is how an unsigned token slipped in beside a signed one is refused. A
	// replay's header map is keyed by string, so the spelling here MUST differ in
	// case from the lowercased base key or the two lines collapse into one.
	ExtraHeaders map[string]string `json:"extra_headers,omitempty"`
}

// signedWire is the wire columns of the signed request req with body: its first
// Authorization line and its signature headers.
func signedWire(req *http.Request, body []byte) vectorWire {
	return vectorWire{
		Method: req.Method, URL: req.URL.String(), BodyHex: hex.EncodeToString(body),
		Authorization:  req.Header.Values("Authorization")[0],
		SignatureAgent: req.Header.Get(SignatureAgentHeader),
		ContentDigest:  req.Header.Get("Content-Digest"),
		SignatureInput: req.Header.Get("Signature-Input"),
		Signature:      req.Header.Get("Signature"),
	}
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
