package resolvers_test

// Resolver default-transport golden-vector emitter.
//
// The four SSRF corpora next door pin what the guard refuses. This one pins which
// resolver faces get the guard at all when the caller injects no transport: the rule
// that a fixed, operator-chosen address takes the plain client and a host another
// party named takes the guarded one (the WellKnownOptions.HTTP comment). Every face
// that dials such a host is a row here. Each row names a face, a target, the scheme
// and host it dials, and the outcome the face's DEFAULT transport produces, and the
// outcome is not written by hand: the emitter drives the Go face against a real
// listener and records what happened, and fails if that differs from the intended
// outcome in the table below.
//
// Every document read is https alone, whatever client it runs on: a row whose target is
// plaintext http is refused with scheme_refused before any connection, on the face's
// default client and on one the caller injects. On a guarded default that target is a
// public address, so the scheme is the row's one fault. The well-known key resolver's
// default dials the URL its operator configured with no address guard, so its
// loopback-https row reaches the listener, and the same plaintext row is refused.
//
// A row's outcome is in the one corpus format: accepted when a connection reached the
// listener, or refused:<token> with the token of the face's refusal, so a face refused
// for the wrong reason (a host check, a decode) does not pass as guarded.
//
// Python and TypeScript replay every row through their public resolver API with the
// same harness: one loopback listener that counts connections, and the row's own host
// for the targets that have no listener. They render the face's error the same way and
// compare it with the row. The one exception is the offer-directory fetch, whose Python
// and TypeScript ports contain every failure, so its refused row is replayed there as
// nothing reached and nothing raised (sdk/parity/reasons.json). Nothing in any SDK is
// replaced; the transport under test is the face's own default, except in a control
// row, which injects a plain client.
//
// The rows are the ones that tell a guarded default from a plain one without a test
// switch in the SDK. Two kinds are left out for that reason. A public address over
// https is reached by both defaults, so a row for it proves nothing about which one a
// face took. A redirect into a reserved address needs a first hop the guard lets through,
// and the only local listener is on loopback, which the guard refuses. So no row shows
// a guarded face reaching anything; each refusal row is its contract. The plain key
// resolver gets no private or link-local row either: a plain transport would dial the
// real address, so the row would wait on the network instead of observing anything.
// Its loopback-https row shows that its default is the plain client, and that the
// listener sees a connection on it.
//
// Redirect re-vetting is a property of the guarded transport, not of a face, and is
// pinned at that level. The peer suites of all three SDKs
// (TestPeerGuardedClientRefusesARedirectIntoEachReservedAddress,
// test_peer_guarded_redirects.py, resolvers-guarded-redirects.peer.test.ts) follow a 302
// from a live peer into each refused row of the shared address corpus through their
// guarded clients and see it refused at the dial with the row's token. Go also pins
// redirect scheme re-vetting and the depth cap (TestPeerGuardedClientRefusesRedirectScheme,
// TestPeerGuardedClientFollowsTheSharedRedirectCorpus).
//
// CHANGING A ROW OBLIGES A CHECK OF THE License.uri SSRF GUARDS in
// proto/fora/v1/fora.proto and Licensing Terms
// (website/src/content/docs/protocol/licensing-terms.mdx), which say what a consumer
// must apply before it fetches a URL another party named.
//
// It only compares (it asserts the committed file matches a fresh emit); a mismatch leaves
// a .got file beside the corpus (vectorio.Check). TEST INFRASTRUCTURE.

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// The outcomes a row is meant to have.
const (
	outcomeAccepted       = vectorio.Accepted         // a connection reached the target listener
	outcomeRefusedAddress = "refused:address_refused" // the dial-time address guard, before any connection
	outcomeRefusedScheme  = "refused:scheme_refused"  // the https-only scheme guard, before any connection
)

// The targets. A row carries the scheme and the host it dials, so no replay keeps its
// own copy of either; an empty host is the loopback listener, whose port exists only at
// run time. The IP literals carry a port so they are bare domains the requirements
// reader accepts; no listener is behind them. Every address row is https, because the
// guarded transport accepts https only and nothing turns that off: over http the scheme
// guard, not the address guard, would refuse. The scheme row of a guarded face dials a
// public address over http, so the scheme is its one fault: the address guard accepts
// that address, and the scheme guard refuses before any connection.
const (
	targetPrivate       = "private"        // privateLiteral over https
	targetLinkLocal     = "link_local"     // linkLocalLiteral over https
	targetPlainHTTP     = "plain_http"     // the listener over http
	targetPublicHTTP    = "public_http"    // publicLiteral over http
	targetLoopbackHTTPS = "loopback_https" // the listener over https
	privateLiteral      = "10.0.0.5:9"
	linkLocalLiteral    = "169.254.169.254:9" // cloud metadata
	publicLiteral       = "93.184.216.34:9"   // the address corpus's public_v4_example
)

// The transport a row runs the face with. Every row but a control runs the face's own
// default; a control row injects a plain client to show the same input does reach the
// listener, so a check before the dial cannot pass as the guard.
const (
	transportDefault = "default"
	transportPlain   = "plain"
)

// The faces that read a URL given whole, by the name every replay maps to its own public
// constructor or reader. The faces that read a host are hostFaces.
const (
	faceKeyResolver      = "wellknown_key_resolver"
	faceRevocationReader = "revocation_list_reader"
	faceLicenseReader    = "license_document_reader"
	faceWBAKeyResolver   = "wba_key_resolver"
)

// defaultsLicenseDigest is a well-formed uri_digest, so the License passes its strict
// check and the read reaches the transport. No served body matches it, which no row
// observes: the outcome is decided before the digest is compared. It is emitted into
// the corpus, so the ports read it rather than copy it.
const defaultsLicenseDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

// resolverDefaultVector is one row. Host is empty for the loopback listener.
type resolverDefaultVector struct {
	Name      string `json:"name"`
	Face      string `json:"face"`
	Target    string `json:"target"`
	Scheme    string `json:"scheme"`
	Host      string `json:"host"`
	Transport string `json:"transport"`
	Outcome   string `json:"outcome"`
}

// targetSpec is how a target is realised: its scheme and its host (empty for the
// listener).
type targetSpec struct {
	scheme, host string
}

var targets = map[string]targetSpec{
	targetPrivate:       {"https", privateLiteral},
	targetLinkLocal:     {"https", linkLocalLiteral},
	targetPlainHTTP:     {"http", ""},
	targetPublicHTTP:    {"http", publicLiteral},
	targetLoopbackHTTPS: {"https", ""},
}

// startDefaultsListener starts the plaintext origin on the reserved address. It counts
// accepted connections, which is the observable that separates a refusal before the dial
// from everything else. It serves nothing: no row's outcome depends on a body. A row of
// the plain transport dials it by design, so the test says so.
func startDefaultsListener(t *testing.T) *harness.Blocked {
	t.Helper()
	l := harness.NewBlocked(t, harness.Plain())
	l.Dialled()
	return l
}

// exerciseFace runs one face against scheme://host, the way a caller would: with its
// default transport when own supplies no client, else with its client injected. A face that builds
// its URL from a host reads it over https, and no option names the scheme.
func exerciseFace(ctx context.Context, face, scheme, host string, own harness.Supplied) error {
	client := own.Client()
	if read, ok := hostFaces[face]; ok {
		return read(ctx, host, faceOptions{own: own})
	}
	base := scheme + "://" + host
	switch face {
	case faceKeyResolver:
		_, err := resolvers.NewWellKnownKeyResolver(base+"/.well-known/fora.json",
			resolvers.WellKnownOptions{HTTP: client}).Resolve(ctx, "ex.v1")
		return err
	case faceRevocationReader:
		_, err := resolvers.ReadRevocationList(ctx, base+"/revocation", resolvers.ReadOptions{Client: client})
		return err
	case faceLicenseReader:
		license := &forav1.License{
			Uri: proto.String(base + "/license"), UriDigest: proto.String(defaultsLicenseDigest),
		}
		_, err := resolvers.ReadLicenseDocument(ctx, license, resolvers.ReadOptions{Client: client})
		return err
	case faceWBAKeyResolver:
		_, err := resolvers.NewWBAKeyResolver(resolvers.WBAKeyResolverOptions{HTTP: client}).
			Resolve(helpers.WithSignatureAgent(ctx, base), "ex.v1")
		return err
	}
	return fmt.Errorf("unknown face %q", face)
}

// refusalOutcome is the outcome of a row that reached no listener: refused:<token> with
// the token of the face's refusal, or, when err carries none, a description that matches
// no outcome.
func refusalOutcome(err error) string {
	if resolvers.RefusalBeforeDial(err) == "" {
		return fmt.Sprintf("not reached, refused with no token: %v", err)
	}
	return vectorio.Outcome(resolvers.RefusalBeforeDial(err))
}

// runDefaultsRow drives one row and returns the outcome the Go face produced.
func runDefaultsRow(t *testing.T, v resolverDefaultVector) string {
	t.Helper()
	// No variable is cleared: the guarded transports read none, and no row can be
	// proxied. The guarded transports drop the proxy, and the plain rows dial 127.0.0.1,
	// which ProxyFromEnvironment never proxies (it also reads the variables only once per
	// process).
	own := harness.Supply(t, harness.Target{}, v.Transport == transportPlain)
	ctx := context.Background()
	if v.Host != "" {
		return refusalOutcome(exerciseFace(ctx, v.Face, v.Scheme, v.Host, own))
	}
	// The loopback origin counts accepted connections, which is the observable that
	// separates a refusal before the dial from everything else.
	l := startDefaultsListener(t)
	err := exerciseFace(ctx, v.Face, v.Scheme, l.Host, own)
	if l.Connections() > 0 {
		return outcomeAccepted
	}
	return refusalOutcome(err)
}

// buildResolverDefaultVectors drives every row and checks it against the intent.
func buildResolverDefaultVectors(t *testing.T) []resolverDefaultVector {
	t.Helper()
	type row struct {
		face, target, transport, want string
	}
	hostFaceNames := []string{faceEndpointResolver, faceRequirements, faceManifestReader, faceDirectoryReader}
	urlFaces := []string{faceRevocationReader, faceLicenseReader}
	// Two key-resolver rows, three per host face, four per URL face, four Web Bot Auth
	// rows.
	rows := make([]row, 0, 3+3*len(hostFaceNames)+5*len(urlFaces)+6)
	// The plain key resolver gets only the targets a plain transport can reach without
	// the network, and a plaintext target on an injected client, which a read refuses
	// all the same.
	rows = append(rows,
		row{faceKeyResolver, targetPlainHTTP, transportDefault, outcomeRefusedScheme},
		row{faceKeyResolver, targetPlainHTTP, transportPlain, outcomeRefusedScheme},
		row{faceKeyResolver, targetLoopbackHTTPS, transportDefault, outcomeAccepted},
	)
	// Every guarded face gets every https target. A face that builds an https URL from
	// a host has no plaintext target; a face that reads a URL it is given gets a public
	// address over http too, whose one fault is the scheme its default transport's scheme
	// check refuses. On an injected plain client, which has no address guard, the
	// plaintext target is the listener, and the scheme is again the one fault.
	for _, face := range append(hostFaceNames, urlFaces...) {
		rows = append(rows,
			row{face, targetPrivate, transportDefault, outcomeRefusedAddress},
			row{face, targetLinkLocal, transportDefault, outcomeRefusedAddress},
		)
		if slices.Contains(urlFaces, face) {
			rows = append(rows,
				row{face, targetPublicHTTP, transportDefault, outcomeRefusedScheme},
				row{face, targetPlainHTTP, transportPlain, outcomeRefusedScheme},
			)
		}
		rows = append(rows, row{face, targetLoopbackHTTPS, transportDefault, outcomeRefusedAddress})
	}
	// The two Web Bot Auth directory faces read over https, so they get https targets
	// only. The key resolver's directory fetch reads the origin a request's
	// Signature-Agent member names, so a member naming a loopback or an internal host is
	// refused before any connection. The offer-directory fetch's control row injects a
	// plain client to show the same input reaches the listener.
	rows = append(rows,
		row{faceWBAKeyResolver, targetPublicHTTP, transportDefault, outcomeRefusedScheme},
		row{faceWBAKeyResolver, targetPlainHTTP, transportPlain, outcomeRefusedScheme},
		row{faceWBAKeyResolver, targetPrivate, transportDefault, outcomeRefusedAddress},
		row{faceWBAKeyResolver, targetLoopbackHTTPS, transportDefault, outcomeRefusedAddress},
		row{faceOfferDirectory, targetLoopbackHTTPS, transportDefault, outcomeRefusedAddress},
		row{faceOfferDirectory, targetLoopbackHTTPS, transportPlain, outcomeAccepted},
	)
	out := make([]resolverDefaultVector, 0, len(rows))
	for _, r := range rows {
		spec := targets[r.target]
		name := r.face + "/" + r.target
		if r.transport != transportDefault {
			name += "/injected_" + r.transport
		}
		v := resolverDefaultVector{
			Name: name, Face: r.face, Target: r.target, Scheme: spec.scheme, Host: spec.host,
			Transport: r.transport,
		}
		t.Run(name, func(t *testing.T) { v.Outcome = runDefaultsRow(t, v) })
		if v.Outcome != r.want {
			t.Fatalf("resolver default vector %s: the Go oracle gave %q, intended %q", name, v.Outcome, r.want)
		}
		out = append(out, v)
	}
	return out
}

// TestGenerateResolverDefaultVectors emits the resolver default-transport corpus.
func TestGenerateResolverDefaultVectors(t *testing.T) {
	doc := map[string]any{
		"license_digest":    defaultsLicenseDigest,
		"resolver_defaults": buildResolverDefaultVectors(t),
	}
	vectorio.Require(t, filepath.Join("testdata", "resolver-default-vectors.json"), doc)
}
