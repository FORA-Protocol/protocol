package resolvers_test

// The peers and readers the well-known document tests share. The file declares no test,
// so every file of the package may use it (ADR-003 rule 5).

import (
	"context"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// serveManifest makes p answer every path with a /.well-known/fora.json
// WellKnownManifest body whose top-level "endpoint" (proto field 12) is *endpoint,
// read per request. A nil or empty endpoint omits the field entirely, modeling an
// otherwise-valid manifest with no endpoint. The peer counts the requests, so a test
// can prove a cache hit short-circuits the fetch.
func serveManifest(p *harness.Peer, endpoint *string) {
	p.AnswerFunc(func(harness.Request) harness.Answer {
		var named string
		if endpoint != nil {
			named = *endpoint
		}
		doc := stack.ManifestDoc(named, nil)
		return harness.JSON(doc)
	})
}

// servedBy starts a peer that answers every path with a.
func servedBy(t *testing.T, a harness.Answer) *harness.Peer {
	t.Helper()
	p := harness.NewPeer(t)
	p.Answer(a)
	return p
}

// endpointResolver is a well-known endpoint resolver that trusts the peer's test CA
// through the SDK's trust parameter, and reads over the SDK's own guarded client.
func endpointResolver(p *harness.Peer) *resolvers.WellKnownEndpointResolver {
	return resolvers.NewWellKnownEndpointResolver(resolvers.WellKnownOptions{TTL: time.Hour, RootCAs: p.Trust})
}

// resolveServed is what endpointResolver answers for the host of p.
func resolveServed(p *harness.Peer) (string, error) {
	return endpointResolver(p).ResolveEndpoint(context.Background(), p.Host)
}

// requirementsReader is a registration-requirements reader that trusts the peer's test
// CA through the SDK's trust parameter, and reads over the SDK's own guarded client.
func requirementsReader(p *harness.Peer, allow func(string) bool) *resolvers.WellKnownRequirementsReader {
	return resolvers.NewWellKnownRequirementsReader(resolvers.WellKnownOptions{RootCAs: p.Trust, Allow: allow})
}

// requirementsServed is what requirementsReader answers for the host of p.
func requirementsServed(p *harness.Peer) (resolvers.RegistrationRequirements, error) {
	return requirementsReader(p, nil).ResolveRegistrationRequirements(context.Background(), p.Host)
}

// acceptedSchema is a registration data schema the SDK accepts.
const acceptedSchema = `{"type":"object","required":["legal_entity"],` +
	`"properties":{"legal_entity":{"type":"string"}}}`

// repeat64 builds a 64-character hex body for a sha256 digest from a 2-char unit.
func repeat64(unit string) string {
	out := ""
	for len(out) < 64 {
		out += unit
	}
	return out[:64]
}
