package connect_test

// A refused redirect never names its target in an RPC error. Every RPC leg refuses
// to follow a 3xx, and the refusal's own message redacts the target to its scheme,
// host and path. net/http wraps that refusal in a *url.Error carrying the raw
// Location the peer sent, credentials included; connect-go discards that wrapper
// before the error reaches this client, which is what keeps the Location out today.
// This pins the result on every face, so a dependency that stopped discarding it
// fails here rather than in a log. The content leg rebuilds the wrapper itself and
// is pinned in the resolvers suite.

import (
	"net/http"
	"testing"
)

func TestARefusedRedirectNeverNamesItsTarget(t *testing.T) {
	t.Parallel()
	redirect := refusal{status: http.StatusFound, contentType: "text/plain", lines: []fieldLine{
		{"Location", redirectTarget},
	}}
	onEachRPCFace(t, redirect, assertRedirectRedacted)
}

// TestTheOfferDerivedLegNeverNamesARedirectsTarget covers the leg whose host
// another party chose.
func TestTheOfferDerivedLegNeverNamesARedirectsTarget(t *testing.T) {
	err := reportUsageToAnswering(t, refusal{
		status: http.StatusFound, contentType: "text/plain",
		lines: []fieldLine{{"Location", redirectTarget}},
	}.answer())
	assertRedirectRedacted(t, err)
}
