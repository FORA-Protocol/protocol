package resolvers_test

// The key documents the resolver tests serve, and their origins: a Web Bot Auth key
// directory and revocation list (wbaOrigin), and a JWK Set (jwksOrigin), each with
// a fetch count and a gate a test can hold its fetches at (fetchGate). They sit in
// a file that declares no test, so every test file of the package may use them
// (ADR-003 rule 5).

import (
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// wbaRevocationPath is the conventional path the test origin serves revocations.
const wbaRevocationPath = "/.well-known/fora-key-revocations.json"

// marshalWBA serializes a WBAFile (carrying keys) as canonical protojson.
func marshalWBA(keys ...*forav1.JsonWebKey) []byte {
	return marshalProtoJSON(&forav1.WBAFile{Keys: keys})
}

// marshalWBAWithRevocation serializes a WBAFile carrying keys and a
// revocation_url pointing at revURL.
func marshalWBAWithRevocation(jwk *forav1.JsonWebKey, revURL string) []byte {
	return marshalProtoJSON(&forav1.WBAFile{Keys: []*forav1.JsonWebKey{jwk}, RevocationUrl: &revURL})
}

// marshalRevocation serializes a KeyRevocationList as canonical protojson.
func marshalRevocation(asOf time.Time, revoked ...string) []byte {
	return marshalProtoJSON(&forav1.KeyRevocationList{AsOf: timestamppb.New(asOf.UTC()), Revoked: revoked})
}

// marshalProtoJSON serializes m as protojson with the proto field names, the shape a
// directory and a revocation list are served in.
func marshalProtoJSON(m proto.Message) []byte {
	raw, _ := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(m)
	return raw
}

// fetchGate counts the fetches a test origin serves, so a test can assert how many
// outbound GETs a burst produced (count). When gate is set, each fetch waits until it
// is closed; when arrived is set, it receives one value per fetch as the fetch
// arrives. Together they keep a single-flight leader in flight, so a concurrent
// burst's coalescing shows.
type fetchGate struct {
	hits    atomic.Int32
	gate    chan struct{}
	arrived chan struct{}
}

// enter counts one fetch, signals its arrival and waits for the gate.
func (g *fetchGate) enter() {
	g.hits.Add(1)
	if g.arrived != nil {
		g.arrived <- struct{}{}
	}
	if g.gate != nil {
		<-g.gate
	}
}

// resetHits zeroes the fetch count.
func (g *fetchGate) resetHits() { g.hits.Store(0) }

// count returns how many fetches arrived since the origin started or resetHits last
// ran.
func (g *fetchGate) count() int32 { return g.hits.Load() }

// wbaOrigin is a minimal peer serving a WBA directory and revocation list at their
// conventional paths. Its fetchGate counts and gates the directory fetches.
type wbaOrigin struct {
	*harness.Peer
	fetchGate
	url       string
	wbaDoc    atomic.Pointer[[]byte]
	wbaStatus atomic.Int32
	revDoc    atomic.Pointer[[]byte]
}

func newWBAOrigin(t *testing.T, opts ...harness.Option) *wbaOrigin {
	t.Helper()
	o := &wbaOrigin{Peer: harness.NewPeer(t, opts...)}
	o.Handle(resolvers.WBADirectoryPath, http.HandlerFunc(o.serveWBA))
	o.Handle(wbaRevocationPath, http.HandlerFunc(o.serveRevocation))
	o.url = o.URL
	return o
}

func (o *wbaOrigin) setWBA(b []byte) { o.wbaDoc.Store(&b) }

func (o *wbaOrigin) setRevocation(b []byte) { o.revDoc.Store(&b) }

func (o *wbaOrigin) revocationURL() string { return o.url + wbaRevocationPath }

func (o *wbaOrigin) setWBAStatus(code int) {
	o.wbaStatus.Store(int32(code)) // small status code
}

func (o *wbaOrigin) serveWBA(w http.ResponseWriter, r *http.Request) {
	o.enter()
	if code := o.wbaStatus.Load(); code != 0 {
		w.WriteHeader(int(code))
		return
	}
	p := o.wbaDoc.Load()
	if p == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	writeSignedDirectory(w, r, *p)
}

func (o *wbaOrigin) serveRevocation(w http.ResponseWriter, _ *http.Request) {
	p := o.revDoc.Load()
	if p == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(*p)
}

// jwksAnswer is the key set of keys as a well-known endpoint serves it. RFC 7517
// member names are lowercase (kty/crv/x/kid). The json tags are required: go-jose
// parses JWK members case-sensitively, so a tag-less struct (capitalized
// "Kty"/"Crv"/"X") produces a non-RFC document that a spec-conformant parser
// rejects. The prior hand-rolled decoder accepted it via Go's case-insensitive
// struct-tag matching — a leniency bug, not a contract; a real well-known endpoint
// emits lowercase members.
func jwksAnswer(keys map[string]ed25519.PublicKey) harness.Answer {
	type jwk struct {
		Kid string `json:"kid"`
		Kty string `json:"kty"`
		Crv string `json:"crv"`
		X   string `json:"x"`
	}
	doc := struct {
		Keys []jwk `json:"keys"`
	}{}
	for kid, pub := range keys {
		doc.Keys = append(doc.Keys, jwk{kid, "OKP", "Ed25519", base64.RawURLEncoding.EncodeToString(pub)})
	}
	return harness.JSON(doc)
}

// jwksOrigin is a peer answering every request with a JWK Set (jwksAnswer). Its
// fetchGate counts and gates every fetch.
type jwksOrigin struct {
	*harness.Peer
	fetchGate
}

func newJWKSOrigin(t *testing.T, keys map[string]ed25519.PublicKey) *jwksOrigin {
	t.Helper()
	o := &jwksOrigin{Peer: harness.NewPeer(t)}
	answer := jwksAnswer(keys)
	o.AnswerFunc(func(harness.Request) harness.Answer {
		o.enter()
		return answer
	})
	return o
}
