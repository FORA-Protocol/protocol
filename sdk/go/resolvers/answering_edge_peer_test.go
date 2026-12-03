//go:build peernet

package resolvers_test

// A delivery edge on the peer network that gives one fixed answer. The content-leg
// emitter records how the fetcher reads each answer and the peer replay serves each
// recorded answer again, so they share it from a file that declares no test (ADR-003
// rule 5).

import (
	"net/http"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/peernet"
)

// answeringEdge is a delivery edge on the peer network that answers every request with
// status, body and contentType, or with no Content-Type at all when contentType is empty.
func answeringEdge(t *testing.T, status int, body, contentType string) *peernet.Peer {
	t.Helper()
	return peernet.Answering(t, func(w http.ResponseWriter, _ *http.Request) {
		if contentType != "" {
			w.Header().Set("Content-Type", contentType)
		} else {
			// Suppressed rather than merely unset: net/http sniffs a type from the
			// first bytes when the handler names none, which would make the
			// no-header case record a header after all.
			w.Header()["Content-Type"] = nil
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
}
