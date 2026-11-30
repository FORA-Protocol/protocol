//go:build peernet

package connect_test

// Shared support for the connect peer tests: the Exchanges, edges and clients those
// tests drive, served by the peer harness (sdk/go/internal/peernet) on the peer
// network. Every server here is a peer on an address the SSRF guard passes, so the
// client reaches it through its normal guarded legs, and trusts it only through
// WithRootCAs holding the run's test CA.

import (
	"context"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	foraserver "github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/peernet"
)

// trusting is the client option that makes every leg a client builds trust the run's
// peers: WithRootCAs holding the test CA, and nothing else. Every peer of a run is
// signed by that one CA, so any peer's pool serves for all of them.
func trusting(peer *peernet.Peer) foraconnect.ClientOption {
	return foraconnect.WithRootCAs(peer.RootCAs)
}

// manifestPeer stands up an Exchange that advertises ITSELF in its well-known manifest
// and serves everything else from rest.
//
// The manifest route and the late-bound origin are the same wherever a test drives the
// offer-derived leg; only the catch-all differs: a redirect, a refusal, a real RPC
// handler. Parameterising the catch-all is what keeps the self-advertising part from
// being retyped per test, where it can quietly drift into advertising something else.
//
// The peer's Host is the bare domain a UsageReport carries: the exchange field names a
// domain, never an origin. It also returns the well-known FETCH COUNT, which is how the
// caching tests tell a second resolve that hit the cache from one that went back to the
// network.
func manifestPeer(t *testing.T, rest http.Handler) (*peernet.Peer, *atomic.Int64) {
	t.Helper()
	return manifestPeerWith(t, rest, nil)
}

// manifestPeerWith is the same server with extra manifest members: terms_digest and the
// account_registration block, which the account verbs read and nothing else does. The
// extras are read per request rather than captured, so a test can revise the served
// document between calls and prove a read went back to the network.
func manifestPeerWith(t *testing.T, rest http.Handler, extra func() map[string]any) (*peernet.Peer, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	peer := peernet.Serve(t, func(p *peernet.Peer) http.Handler {
		return selfAdvertising(func() string { return p.URL }, rest, extra, &hits)
	})
	return peer, &hits
}

// exchangePeer stands up ONE host serving both the Exchange's RPC endpoint and its own
// /.well-known/fora.json, which is what a real Exchange does, and what the same-host
// check requires. It returns the peer, whose Host a report routes on, plus the
// well-known fetch counter.
func exchangePeer(
	t *testing.T, sig signingFixture, svc forav1connect.ExchangeServiceHandler,
) (*peernet.Peer, *atomic.Int64) {
	t.Helper()
	return exchangePeerWith(t, sig, svc, nil)
}

// exchangePeerWith is the same host with extra manifest members, for the account verbs,
// which read terms_digest and the published data_schema out of the very document that
// advertises the endpoint.
func exchangePeerWith(
	t *testing.T, sig signingFixture, svc forav1connect.ExchangeServiceHandler, extra func() map[string]any,
) (*peernet.Peer, *atomic.Int64) {
	t.Helper()
	path, h := foraserver.NewExchangeServiceHandler(svc, foraserver.WithKeyResolver(sig.resolver))
	rpc := http.NewServeMux()
	rpc.Handle(path, h)
	return manifestPeerWith(t, rpc, extra)
}

// signingClient is homeClient trusting the run's peers, with extra options appended.
func signingClient(peer *peernet.Peer, sig signingFixture, extra ...foraconnect.ClientOption) *foraconnect.Client {
	return homeClient(sig, append([]foraconnect.ClientOption{trusting(peer)}, extra...)...)
}

// reportUsageAt sends a usage report naming exchange from a client that signs as a fresh
// fixture and trusts the run's peers, and returns the client's error. The report routes
// to the endpoint exchange's own manifest advertises.
func reportUsageAt(ctx context.Context, t *testing.T, peer *peernet.Peer, exchange string) error {
	t.Helper()
	_, err := signingClient(peer, newSigningFixture(t)).ReportUsage(ctx, &forav1.UsageReport{
		Exchange:      exchange,
		TransactionId: "txn-1",
		Usage:         &forav1.Usage{Function: []string{"ai-input"}},
	})
	return err
}

// fetchClient builds a client that fetches from the run's edges as the signing fixture's
// agent, with extra options appended.
func fetchClient(peer *peernet.Peer, sig signingFixture, extra ...foraconnect.ClientOption) *foraconnect.Client {
	return signingClient(peer, sig, append([]foraconnect.ClientOption{foraconnect.WithAgentKey(sig.pub)}, extra...)...)
}

// edgePeer is a delivery edge that answers every request with h.
func edgePeer(t *testing.T, h http.HandlerFunc) *peernet.Peer {
	t.Helper()
	return peernet.Serve(t, func(*peernet.Peer) http.Handler { return h })
}

// headerEdge is a delivery edge that serves body and records the value of the named
// request header on each fetch.
func headerEdge(t *testing.T, header, body string) (*peernet.Peer, *string) {
	t.Helper()
	var got string
	edge := edgePeer(t, func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get(header)
		_, _ = w.Write([]byte(body))
	})
	return edge, &got
}

// manifestNaming serves a manifest advertising endpoint, whoever it names, and answers
// anything else 404.
func manifestNaming(t *testing.T, endpoint string) *peernet.Peer {
	t.Helper()
	return edgePeer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != helpers.WellKnownPath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ver": helpers.WellKnownManifestVersion, "endpoint": endpoint})
	})
}

// selfAdvertising serves an Exchange's well-known manifest naming origin() as its
// endpoint, with the extra members, counting each fetch in hits, and everything
// else from rest. origin is read per request, so a server can learn its own URL
// after it starts.
func selfAdvertising(
	origin func() string, rest http.Handler, extra func() map[string]any, hits *atomic.Int64,
) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(helpers.WellKnownPath, func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		doc := map[string]any{
			"ver":      helpers.WellKnownManifestVersion,
			"endpoint": origin(),
			"role":     "ROLE_EXCHANGE",
		}
		if extra != nil {
			for k, v := range extra() {
				doc[k] = v
			}
		}
		_ = json.NewEncoder(w).Encode(doc)
	})
	mux.Handle("/", rest)
	return mux
}
