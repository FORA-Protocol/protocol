package harness_test

// The requests the harness's own tests send to a peer.

import (
	"io"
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

// getLater sends a GET for url over a client that trusts the target, without waiting for
// it, and returns a channel that receives the body it is answered with, or the error it
// failed with.
func getLater(t *testing.T, target harness.Target, url string) <-chan string {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	answered := make(chan string, 1)
	client := harness.OwnClient(t, target)
	go func() {
		resp, err := client.Do(req)
		if err != nil {
			answered <- err.Error()
			return
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		answered <- string(body)
	}()
	return answered
}

// closed reports whether ch is closed, without waiting.
func closed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// answeredYet returns the first body or error one of the answers getLater returned
// has received, without waiting, and whether there was one.
func answeredYet(answers ...<-chan string) (string, bool) {
	for _, answered := range answers {
		select {
		case body := <-answered:
			return body, true
		default:
		}
	}
	return "", false
}
