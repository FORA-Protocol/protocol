package stack

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

// Origin is a peer that serves the well-known documents of the protocol.
type Origin struct {
	*harness.Peer
	manifestHits atomic.Int64
}

// NewOrigin starts an Origin. Its document routes answer 404 until a test serves one.
func NewOrigin(tb testing.TB, opts ...harness.Option) *Origin {
	tb.Helper()
	return &Origin{Peer: harness.NewPeer(tb, opts...)}
}

// Manifest serves doc as the origin's /.well-known/fora.json, and counts each fetch
// (ManifestHits). doc is the value of the document, an harness.Answer to serve a
// malformed one, or a func() any that returns either, called per request so a test can
// revise the served document between calls and prove a read went back to the network.
func (o *Origin) Manifest(doc any) {
	o.RouteFunc(helpers.WellKnownPath, func(harness.Request) harness.Answer {
		o.manifestHits.Add(1)
		if current, ok := doc.(func() any); ok {
			return asAnswer(current())
		}
		return asAnswer(doc)
	})
}

// ManifestHits returns how many times the manifest was fetched: how a test tells a
// second resolve that hit the cache from one that went back to the network.
func (o *Origin) ManifestHits() int64 { return o.manifestHits.Load() }

func asAnswer(doc any) harness.Answer {
	if a, ok := doc.(harness.Answer); ok {
		return a
	}
	return harness.JSON(doc)
}

// ManifestDoc is the manifest of an Exchange at endpoint, with extra members: the
// version, the Exchange role, and the endpoint when it is not empty.
func ManifestDoc(endpoint string, extra map[string]any) map[string]any {
	doc := map[string]any{"ver": helpers.WellKnownManifestVersion, "role": "ROLE_EXCHANGE"}
	if endpoint != "" {
		doc["endpoint"] = endpoint
	}
	for k, v := range extra {
		doc[k] = v
	}
	return doc
}

// Exchange is an Origin that advertises itself: its manifest names the peer's own URL as
// the Exchange's endpoint. NewExchange takes the options of any peer, so a test names it
// (harness.Named) and serves every other path (harness.Serving) as it does for NewPeer.
type Exchange struct {
	*Origin
	mu    sync.Mutex
	extra func() map[string]any
}

// ManifestMembers adds the members extra returns to the manifest. extra is read per
// request, so a test can revise the served document between calls and prove a read went
// back to the network.
func (e *Exchange) ManifestMembers(extra func() map[string]any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.extra = extra
}

func (e *Exchange) manifest() any {
	e.mu.Lock()
	extra := e.extra
	e.mu.Unlock()
	var members map[string]any
	if extra != nil {
		members = extra()
	}
	return ManifestDoc(e.URL, members)
}

// NewExchange starts an Exchange peer, "exchange" of the cast unless harness.Named says
// otherwise.
func NewExchange(tb testing.TB, opts ...harness.Option) *Exchange {
	tb.Helper()
	e := &Exchange{Origin: NewOrigin(tb, append([]harness.Option{harness.Named("exchange")}, opts...)...)}
	e.Manifest(e.manifest)
	return e
}
