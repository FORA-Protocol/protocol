package resolvers_test

// The in-process TLS origin the document-reader tests read from, the documents it serves,
// and the key directory member it signs with. The reader tests and the guard tests both
// use them, so they sit in a file that declares no test (ADR-003 rule 5).

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

type served struct {
	body        string
	contentType string // "" sends no Content-Type
	status      int
	// signed answers as a key directory: signed by every listed key a test
	// registered, under the profile's media type (writeSignedDirectory).
	signed bool
}

// documentOrigin serves each path's document verbatim, under the label given.
func documentOrigin(t *testing.T, docs map[string]served) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		doc, ok := docs[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if doc.signed {
			writeSignedDirectory(w, r, []byte(doc.body))
			return
		}
		if doc.contentType != "" {
			w.Header().Set("Content-Type", doc.contentType)
		} else {
			w.Header()["Content-Type"] = nil // suppress net/http's sniffed default
		}
		if doc.status != 0 {
			w.WriteHeader(doc.status)
		}
		_, _ = w.Write([]byte(doc.body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

const readerJWK = `{"kty":"OKP","crv":"Ed25519","use":"sig","alg":"EdDSA","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","not_before":"2026-05-01T00:00:00Z","not_after":"2027-05-01T00:00:00Z"}`

func init() {
	// The private half of readerJWK, the RFC 8037 Appendix A test key.
	priv, _ := vectorio.KeyFromSeed(vectorio.SeedBytes(vectorio.RFC8037SeedHex))
	registerDirectoryKey(priv)
}
