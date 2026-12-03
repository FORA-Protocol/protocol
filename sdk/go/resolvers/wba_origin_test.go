package resolvers_test

// The Web Bot Auth key directory and revocation list documents the resolver tests
// build, and the origin that serves them. They sit in a file that declares no test,
// so every test file of the package may use them (ADR-003 rule 5).

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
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

// wbaOrigin is a minimal httptest server serving a WBA directory and
// revocation list at their conventional paths.
type wbaOrigin struct {
	*httptest.Server
	url       string
	wbaDoc    atomic.Pointer[[]byte]
	wbaStatus atomic.Int32
	revDoc    atomic.Pointer[[]byte]
}

func newWBAOrigin(_ []byte) *wbaOrigin {
	o := &wbaOrigin{}
	mux := http.NewServeMux()
	mux.HandleFunc(resolvers.WBADirectoryPath, o.serveWBA)
	mux.HandleFunc(wbaRevocationPath, o.serveRevocation)
	o.Server = httptest.NewTLSServer(mux)
	o.url = o.URL
	return o
}

func (o *wbaOrigin) close() { o.Close() }

func (o *wbaOrigin) setWBA(b []byte) { o.wbaDoc.Store(&b) }

func (o *wbaOrigin) setRevocation(b []byte) { o.revDoc.Store(&b) }

func (o *wbaOrigin) revocationURL() string { return o.url + wbaRevocationPath }

func (o *wbaOrigin) setWBAStatus(code int) {
	o.wbaStatus.Store(int32(code)) // small status code
}

func (o *wbaOrigin) serveWBA(w http.ResponseWriter, r *http.Request) {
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
