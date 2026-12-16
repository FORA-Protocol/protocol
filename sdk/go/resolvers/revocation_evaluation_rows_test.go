package resolvers_test

// The revocation-evaluation corpus's row type and the resolution each row drives. The
// emitter writes the rows and the replay reads them, so they sit in a file that declares
// no test (ADR-003 rule 5).

import (
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

// revocationEvaluationVector is one directory that names a revocation channel, or none, and
// whether a resolver hands out the key it lists.
type revocationEvaluationVector struct {
	Name string `json:"name"`
	// Face is the resolver that reads the directory: wba_key_resolver, which resolves a
	// request signer's key, or offer_key_resolver, which resolves an Exchange's
	// offer-signing key.
	Face string `json:"face"`
	// RevocationURL is what the directory declares: none, a revocation_url on the
	// directory's own origin (anchored), or one on another host (unanchored), which profile
	// 1.1 makes a discovery failure of the directory.
	RevocationURL string `json:"revocation_url"`
	// List says whether the list the revocation_url names can be read: served, or
	// unreadable (the host answers 404); or one list followed by another, which the
	// resolver reads when it reads the directory again two hours on. as_of is optional, and
	// the second list replaces the first whenever either carries none:
	// replaced_without_as_of serves a list with as_of that names the key, then one without
	// as_of that names nothing; as_of_after_none serves a list without as_of that names the
	// key, then one with as_of that names nothing. Either way the key resolves.
	List string `json:"list"`
	// Outcome is accepted, the key resolves, or refused:<token>: a list that cannot be read,
	// or that sits off the directory's origin, leaves revocation unevaluated, and no key is
	// handed out.
	Outcome string `json:"outcome"`
}

func (v revocationEvaluationVector) rowName() string    { return v.Name }
func (v revocationEvaluationVector) rowOutcome() string { return v.Outcome }

const (
	urlNone       = "none"
	urlAnchored   = "anchored"
	urlUnanchored = "unanchored"
	listServed    = "served"
	listMissing   = "unreadable"
	listReplaced  = "replaced_without_as_of"
	listAsOfAdded = "as_of_after_none"
)

// resolveUnderRevocation serves the directory v describes and resolves its key through
// v's face, and returns the outcome in the corpus format. The key stays valid long after
// wbaAnchor, so a row that reads the directory again later still finds it active.
func resolveUnderRevocation(t *testing.T, v revocationEvaluationVector) string {
	t.Helper()
	priv, jwk := newSigningKey("revocation-evaluation", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(1000*time.Hour))
	pub := priv.Public().(ed25519.PublicKey)
	origin := serveRevocationVector(t, v, jwk)
	tp := mustThumbprint(t, pub)
	var lists [2][]byte
	switch v.List {
	case listReplaced:
		lists = [2][]byte{marshalRevocation(wbaAnchor, tp), harness.ProtoJSON(&forav1.KeyRevocationList{})}
	case listAsOfAdded:
		lists = [2][]byte{harness.ProtoJSON(&forav1.KeyRevocationList{Revoked: []string{tp}}), marshalRevocation(wbaAnchor)}
	default:
		return faceOutcome(t, v.Name, v.Face, origin.Peer, pub)
	}
	origin.Revocations(lists[0])
	now := wbaAnchor
	resolve := faceResolver(t, v.Face, origin.Peer, pub, &now)
	if _, err := resolve(); !errors.Is(err, revokedVerdict[v.Face]) {
		t.Fatalf("%s: the first list names the key, so the resolver must refuse it: %v, want %v",
			v.Name, err, revokedVerdict[v.Face])
	}
	requireListReads(t, v.Name, origin, 1)
	origin.Revocations(lists[1])
	// Past every resolver's cache lifetime, so the next resolve reads the directory and
	// its list again.
	now = wbaAnchor.Add(2 * time.Hour)
	got, err := resolve()
	requireListReads(t, v.Name, origin, 2)
	return faceVerdict(t, v.Name, pub, got, err)
}

// revokedVerdict is what each face answers for a key its directory's list revokes: the
// WBA key resolver refuses the key it was asked for as revoked, and the offer-key
// resolver, whose selector screens the revoked key out, finds a key listed but none it
// may select.
var revokedVerdict = map[string]error{faceWBAKey: helpers.ErrKeyRevoked, faceOfferKey: helpers.ErrKeyOutsideWindow}

// requireListReads fails the row unless origin's revocation list has been read want
// times: the list a step depends on was read.
func requireListReads(t *testing.T, name string, origin *stack.Origin, want int64) {
	t.Helper()
	if n := origin.RevocationHits(); n != want {
		t.Fatalf("%s: the revocation list was read %d times, want %d", name, n, want)
	}
}

// serveRevocationVector serves the directory v describes, with the revocation list it
// names on the origin's own host or another, and returns the directory's origin. Both
// serve on port 443, where profile 1.1 keeps a revocation list, so the test that calls
// it runs alone (harness.OnPort443).
func serveRevocationVector(t *testing.T, v revocationEvaluationVector, jwk *forav1.JsonWebKey) *stack.Origin {
	t.Helper()
	origin := stack.NewOrigin(t, harness.OnPort443())
	listHost := origin
	switch v.RevocationURL {
	case urlNone:
		origin.Directory(marshalWBA(jwk))
	case urlAnchored, urlUnanchored:
		if v.RevocationURL == urlUnanchored {
			listHost = stack.NewOrigin(t, harness.Named("exchange"), harness.OnPort443())
		}
		origin.Directory(marshalWBAWithRevocation(jwk, listHost.RevocationURL()))
	default:
		t.Fatalf("%s: revocation_url %q is none, anchored or unanchored", v.Name, v.RevocationURL)
	}
	if v.List == listServed {
		listHost.Revocations(marshalRevocation(wbaAnchor))
	}
	return origin
}
