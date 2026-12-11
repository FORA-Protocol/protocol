package stack

import (
	"encoding/json"
	"sync"
	"sync/atomic"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

// Origin is a peer that serves the well-known documents of the protocol.
type Origin struct {
	*harness.Peer
	manifestHits       atomic.Int64
	entitlementKeyHits atomic.Int64
	revocationHits     atomic.Int64
	directoryHits      atomic.Int64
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
	o.serveDocument(helpers.WellKnownPath, doc, jsonMediaType, &o.manifestHits)
}

// ManifestHits returns how many times the manifest was fetched: how a test tells a
// second resolve that hit the cache from one that went back to the network.
func (o *Origin) ManifestHits() int64 { return o.manifestHits.Load() }

// jsonMediaType is the media type of a well-known document the profile gives no own one.
const jsonMediaType = "application/json"

// serveDocument serves doc at path, as Manifest describes doc, and counts each fetch in
// hits. A document value is served under mediaType.
func (o *Origin) serveDocument(path string, doc any, mediaType string, hits *atomic.Int64) {
	o.RouteFunc(path, func(harness.Request) harness.Answer {
		hits.Add(1)
		if current, ok := doc.(func() any); ok {
			return documentAnswer(current(), mediaType)
		}
		return documentAnswer(doc, mediaType)
	})
}

// documentAnswer is the answer that serves doc under mediaType: an harness.Answer as it
// is, a proto message as protojson (harness.ProtoJSON), bytes as they are, and any other
// value as JSON.
func documentAnswer(doc any, mediaType string) harness.Answer {
	var body []byte
	switch d := doc.(type) {
	case harness.Answer:
		return d
	case proto.Message:
		body = harness.ProtoJSON(d)
	case []byte:
		body = d
	default:
		b, err := json.Marshal(d)
		if err != nil {
			panic("stack: a document a test serves does not encode as JSON: " + err.Error())
		}
		body = b
	}
	return harness.Bytes(body).WithHeader("Content-Type", mediaType)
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
