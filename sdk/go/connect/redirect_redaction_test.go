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
	"context"
	"net/http"
	"strings"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
)

// redirectTarget carries a credential in every part a URL can carry one: userinfo,
// the query and the fragment.
const redirectTarget = "https://user:pw-6c1f0e@elsewhere.test/next?token=s3cret-6c1f0e#frag-6c1f0e"

var redirectSecrets = []string{"pw-6c1f0e", "s3cret-6c1f0e", "frag-6c1f0e"}

// assertRedirectRedacted fails unless err is the refusal of a redirect whose message
// names no secret of the target, while still naming where it pointed.
func assertRedirectRedacted(t *testing.T, err error) {
	t.Helper()
	wantCallError(t, err, foraconnect.CallUnreachable)
	cerr := callErrorFrom(t, err)
	msg := cerr.Error()
	for _, secret := range redirectSecrets {
		if strings.Contains(msg, secret) {
			t.Errorf("the message names %q from the redirect target: %s", secret, msg)
		}
	}
	if !strings.Contains(msg, "elsewhere.test/next") {
		t.Errorf("the message no longer says where the redirect pointed: %s", msg)
	}
}

func TestARefusedRedirectNeverNamesItsTarget(t *testing.T) {
	t.Parallel()
	redirect := refusal{status: http.StatusFound, contentType: "text/plain", lines: []fieldLine{
		{"Location", redirectTarget},
	}}
	onEachRPCFace(t, redirect, assertRedirectRedacted)
}

// TestTheOfferDerivedLegNeverNamesARedirectsTarget covers the leg whose host
// another party chose. Not parallel: the loopback posture is set in the environment.
func TestTheOfferDerivedLegNeverNamesARedirectsTarget(t *testing.T) {
	domain, _ := loopbackManifestServer(t,
		refusalHandler(http.StatusFound, "text/plain", "", fieldLine{"Location", redirectTarget}))
	err := reportUsage(context.Background(), t, &forav1.UsageReport{
		Exchange:      domain,
		TransactionId: "txn-1",
		Usage:         &forav1.Usage{Function: []string{"ai-input"}},
	})
	assertRedirectRedacted(t, err)
}
