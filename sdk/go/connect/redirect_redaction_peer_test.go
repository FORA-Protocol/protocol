//go:build peernet

package connect_test

// The offer-derived leg never names a refused redirect's target, against a live Exchange
// on the peer network.

import (
	"context"
	"net/http"
	"testing"
)

// TestPeerTheOfferDerivedLegNeverNamesARedirectsTarget covers the leg whose host
// another party chose.
func TestPeerTheOfferDerivedLegNeverNamesARedirectsTarget(t *testing.T) {
	peer, _ := manifestPeer(t,
		refusalHandler(http.StatusFound, "text/plain", "", fieldLine{"Location", redirectTarget}))
	assertRedirectRedacted(t, reportUsageAt(context.Background(), t, peer, peer.Host))
}
