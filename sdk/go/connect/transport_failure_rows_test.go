package connect

// The transport-failure corpus: its path, its rows, the cases that make them, and the
// error a client reports for a case.

import (
	"context"
	"errors"
	"net/http"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

const transportFailureVectorsPath = "testdata/transport-failure-vectors.json"

type transportFailureVector struct {
	Name string `json:"name"`
	// Status is what the thing in front of the service answered with.
	Status int `json:"status"`
	// Body is the bytes it sent. Not an envelope in most cases — that is the point.
	Body string `json:"body"`
	// ContentType as served, because a proxy's HTML page announces itself.
	ContentType string `json:"content_type"`
	// Kind is the failure class every SDK must report, as the Go client reports it.
	Kind string `json:"kind"`
	// Outcome is "refused:" and what the client reports for the failure (CallError.ReasonOf):
	// the Connect code it derived, or the failure class when it derived none.
	Outcome string `json:"outcome"`
	// Retryable restates the consequence the class carries, so a replay that only
	// compared the label would still be asserting the thing that matters.
	Retryable bool `json:"retryable"`
}

// The answers a deployment's own infrastructure gives, none of them from the service.
var transportFailureCases = []struct {
	name        string
	status      int
	body        string
	contentType string
}{
	{"gateway_502_html", http.StatusBadGateway, "<html><body>502 Bad Gateway</body></html>", "text/html"},
	{"gateway_503_empty", http.StatusServiceUnavailable, "", "text/plain"},
	{"gateway_504_text", http.StatusGatewayTimeout, "upstream timed out", "text/plain"},
	{"gateway_500_html", http.StatusInternalServerError, "<html>500</html>", "text/html"},
	{"throttled_429_empty", http.StatusTooManyRequests, "", "text/plain"},
	{"not_found_404_html", http.StatusNotFound, "<html>404</html>", "text/html"},
	{"forbidden_403_empty", http.StatusForbidden, "", "text/plain"},
	{"unauthorized_401_empty", http.StatusUnauthorized, "", "text/plain"},
	{"bad_request_400_text", http.StatusBadRequest, "malformed", "text/plain"},
	// A JSON body that IS well-formed and carries no code: connect-go falls back to the
	// status for this one too, which is the case a reader looking only for `code` misses.
	{"json_envelope_without_a_code", http.StatusServiceUnavailable, `{"message":"draining"}`, "application/json"},
}

func buildTransportFailureVectors(t *testing.T) []transportFailureVector {
	t.Helper()
	out := make([]transportFailureVector, 0, len(transportFailureCases))
	for i, c := range transportFailureCases {
		callErr := transportFailureCallError(t, i)
		out = append(out, transportFailureVector{
			Name:        c.name,
			Status:      c.status,
			Body:        c.body,
			ContentType: c.contentType,
			Kind:        callErr.Kind.String(),
			Outcome:     vectorio.Outcome(callErr.ReasonOf()),
			Retryable:   callErr.Kind == CallUnreachable,
		})
	}
	return out
}

// transportFailureCallError replays case i through the real client and returns its
// CallError.
func transportFailureCallError(t *testing.T, i int) *CallError {
	t.Helper()
	c := transportFailureCases[i]
	srv := harness.NewPeer(t)
	srv.Answer(harness.Bytes([]byte(c.body)).WithStatus(c.status).WithHeader("Content-Type", c.contentType))
	_, err := NewClient(
		srv.URL,
		WithRootCAs(srv.Trust),
	).Discover(context.Background(), &forav1.ResourceQuery{
		Exchange: vectorio.ExchangeHost, Uris: []string{"https://publisher.test/a"}, Requester: harness.Requester(),
	})
	var callErr *CallError
	if !errors.As(err, &callErr) {
		t.Fatalf("%s: not a typed failure: %v", c.name, err)
	}
	return callErr
}
