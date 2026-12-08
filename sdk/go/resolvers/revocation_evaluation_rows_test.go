package resolvers_test

// The revocation-evaluation corpus's row type and the resolution each row drives. The
// emitter writes the rows and the replay reads them, so they sit in a file that declares
// no test (ADR-003 rule 5).

import (
	"context"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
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
	// unreadable (the host answers 404).
	List string `json:"list"`
	// Outcome is accepted, the key resolves, or refused:<token>: a list that cannot be read,
	// or that sits off the directory's origin, leaves revocation unevaluated, and no key is
	// handed out.
	Outcome string `json:"outcome"`
}

const (
	faceWBAKey    = "wba_key_resolver"
	faceOfferKey  = "offer_key_resolver"
	urlNone       = "none"
	urlAnchored   = "anchored"
	urlUnanchored = "unanchored"
	listServed    = "served"
	listMissing   = "unreadable"
)

// resolveUnderRevocation serves the directory v describes and resolves its key through
// v's face, and returns the outcome in the corpus format.
func resolveUnderRevocation(t *testing.T, v revocationEvaluationVector) string {
	t.Helper()
	pub, jwk := activeWindowJWK("revocation-evaluation")
	origin := serveRevocationVector(t, v, jwk)

	ctx := context.Background()
	now := wbaAnchor
	var err error
	switch v.Face {
	case faceWBAKey:
		_, err = wbaResolver(origin.Trust).Resolve(helpers.WithSignatureAgent(ctx, origin.url), mustThumbprint(t, pub))
	case faceOfferKey:
		_, err = offerKeyResolver(origin.Trust, time.Minute, &now).Resolve(ctx, origin.Host)
	default:
		t.Fatalf("%s: face %q is neither resolver", v.Name, v.Face)
	}
	if err == nil {
		return vectorio.Accepted
	}
	if helpers.RefusalReason(err) == "" {
		t.Fatalf("%s: the resolver failed with no refusal token: %v", v.Name, err)
	}
	return vectorio.Outcome(helpers.RefusalReason(err))
}

// serveRevocationVector serves the directory v describes, with the revocation list it
// names on the origin's own host or another, and returns the directory's origin. Both
// serve on port 443, where profile 1.1 keeps a revocation list, so the test that calls
// it runs alone (harness.OnPort443).
func serveRevocationVector(t *testing.T, v revocationEvaluationVector, jwk *forav1.JsonWebKey) *wbaOrigin {
	t.Helper()
	origin := newWBAOrigin(t, harness.OnPort443())
	listHost := origin
	switch v.RevocationURL {
	case urlNone:
		origin.setWBA(marshalWBA(jwk))
	case urlAnchored, urlUnanchored:
		if v.RevocationURL == urlUnanchored {
			listHost = newWBAOrigin(t, harness.Named("exchange"), harness.OnPort443())
		}
		origin.setWBA(marshalWBAWithRevocation(jwk, listHost.revocationURL()))
	default:
		t.Fatalf("%s: revocation_url %q is none, anchored or unanchored", v.Name, v.RevocationURL)
	}
	if v.List == listServed {
		listHost.setRevocation(marshalRevocation(wbaAnchor))
	}
	return origin
}
