package harness_test

// The two requests the harness's own tests send to a peer.

import (
	"net/http"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

// get sends a GET for url over a connection that trusts the target, and returns the reply.
func get(t *testing.T, target harness.Target, url string) harness.Reply {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	return target.Do(t, req)
}

// try sends a GET for url through client and returns its error, closing the response.
func try(t *testing.T, client interface {
	Do(*http.Request) (*http.Response, error)
}, url string,
) error {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	return err
}
