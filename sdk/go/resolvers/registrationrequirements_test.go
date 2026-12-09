package resolvers_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// serveRequirementsManifest makes p answer every path with a manifest carrying the members
// the registration reader looks at. A nil digest or schema omits the member entirely, which
// is how "this Exchange publishes none" looks on the wire. The digest is read per request,
// and the peer counts the requests, because the reader's central promise is that every
// read is a fresh fetch.
func serveRequirementsManifest(p *harness.Peer, role string, digest *string, schema json.RawMessage) {
	p.AnswerFunc(func(harness.Request) harness.Answer {
		doc := stack.ManifestDoc(vectorio.ExchangeURL, map[string]any{"role": role})
		if digest != nil {
			doc["terms_digest"] = *digest
		}
		if schema != nil {
			doc["account_registration"] = map[string]any{"data_schema": schema}
		}
		return harness.JSON(doc)
	})
}

func TestRequirements_readsDigestAndSchema(t *testing.T) {
	digest := "sha256:" + repeat64("ab")
	srv := harness.NewPeer(t)
	serveRequirementsManifest(srv, "ROLE_EXCHANGE", &digest, json.RawMessage(acceptedSchema))
	got, err := requirementsServed(srv)
	if err != nil {
		t.Fatalf("resolve requirements: %v", err)
	}
	if got.TermsDigest == nil || *got.TermsDigest != digest {
		t.Fatalf("terms digest = %v, want %q", got.TermsDigest, digest)
	}
	if got.Verdict != helpers.SchemaAccepted {
		t.Fatalf("verdict = %v, want accepted", got.Verdict)
	}
	// The schema is not merely present, it is the one that was served: a payload
	// missing the required member must fail against it.
	if fails := got.Schema.Validate(map[string]any{}); len(fails) == 0 {
		t.Fatal("compiled schema accepted a payload missing a required member")
	}
	if fails := got.Schema.Validate(map[string]any{"legal_entity": "Thistlecomb"}); len(fails) != 0 {
		t.Fatalf("compiled schema refused a conforming payload: %v", fails)
	}
}

// The rule this reader exists for: a cached endpoint is fine, a cached digest is
// not. Two reads must produce two fetches, and the second must see the new value.
func TestRequirements_everyReadIsAFreshFetch(t *testing.T) {
	digest := "sha256:" + repeat64("ab")
	srv := harness.NewPeer(t)
	serveRequirementsManifest(srv, "ROLE_EXCHANGE", &digest, nil)
	r := requirementsReader(srv, nil)
	host := srv.Host

	if _, err := r.ResolveRegistrationRequirements(context.Background(), host); err != nil {
		t.Fatalf("first read: %v", err)
	}
	digest = "sha256:" + repeat64("cd")
	got, err := r.ResolveRegistrationRequirements(context.Background(), host)
	if err != nil {
		t.Fatalf("second read: %v", err)
	}
	if hits := len(srv.Requests()); hits != 2 {
		t.Fatalf("manifest fetches = %d, want 2; the digest was served from a cache", hits)
	}
	if got.TermsDigest == nil || *got.TermsDigest != digest {
		t.Fatalf("second read returned %v, want the revised %q", got.TermsDigest, digest)
	}
}

func TestRequirements_publishingNeitherIsANormalAnswer(t *testing.T) {
	srv := harness.NewPeer(t)
	serveRequirementsManifest(srv, "ROLE_EXCHANGE", nil, nil)
	got, err := requirementsServed(srv)
	if err != nil {
		t.Fatalf("an Exchange publishing neither member is not an error: %v", err)
	}
	if got.TermsDigest != nil {
		t.Fatalf("terms digest = %q, want nil", *got.TermsDigest)
	}
	if got.Schema != nil || got.Verdict != helpers.SchemaNotPublished {
		t.Fatalf("schema = %v verdict = %v, want nil / not_published", got.Schema, got.Verdict)
	}
}

// A schema this SDK refuses is reported, never raised: the contract requires a
// client that cannot check locally to send anyway and let the Exchange decide.
func TestRequirements_aRefusedSchemaIsAVerdictNotAnError(t *testing.T) {
	wrongDialect := json.RawMessage(
		`{"$schema":"https://json-schema.org/draft/2019-09/schema","type":"object"}`)
	srv := harness.NewPeer(t)
	serveRequirementsManifest(srv, "ROLE_EXCHANGE", nil, wrongDialect)
	got, err := requirementsServed(srv)
	if err != nil {
		t.Fatalf("a refused schema must not fail the read: %v", err)
	}
	if got.Verdict != helpers.SchemaWrongDialect {
		t.Fatalf("verdict = %v, want wrong_dialect", got.Verdict)
	}
	if got.Schema != nil {
		t.Fatal("a refused schema must not be returned")
	}
	// And the nil schema must behave as "nothing to enforce" rather than as a veto.
	if fails := got.Schema.Validate(map[string]any{}); len(fails) != 0 {
		t.Fatalf("a refused schema became a local veto: %v", fails)
	}
}

func TestRequirements_refusesBeforeDialling(t *testing.T) {
	srv := harness.NewPeer(t)
	serveRequirementsManifest(srv, "ROLE_EXCHANGE", nil, nil)
	host := srv.Host

	t.Run("a value that is not a bare domain", func(t *testing.T) {
		// A path smuggled into the domain would choose WHAT is fetched, because the
		// URL is built by concatenation.
		_, err := requirementsReader(srv, nil).ResolveRegistrationRequirements(
			context.Background(), host+"/evil")
		if !errors.Is(err, helpers.ErrInvalidHost) {
			t.Fatalf("err = %v, want ErrInvalidHost", err)
		}
	})

	t.Run("a domain the deployment excludes", func(t *testing.T) {
		_, err := requirementsReader(srv, func(string) bool { return false }).
			ResolveRegistrationRequirements(context.Background(), host)
		if !errors.Is(err, resolvers.ErrExchangeNotPermitted) {
			t.Fatalf("err = %v, want ErrExchangeNotPermitted", err)
		}
	})

	if hits := len(srv.Requests()); hits != 0 {
		t.Fatalf("manifest fetches = %d, want 0; a refusal reached the network", hits)
	}
}

// Registration requirements are an Exchange's to publish. A manifest claiming
// another role is refused rather than read for members it has no business
// carrying — and so is one naming no role at all, since the contract requires the
// field and reading silence as assent would leave the check advisory.
func TestRequirements_refusesAManifestThatIsNotAnExchange(t *testing.T) {
	for _, role := range []string{"ROLE_BROKER", "ROLE_AGENT", "ROLE_PUBLISHER", ""} {
		name := role
		if name == "" {
			name = "no role at all"
		}
		t.Run(name, func(t *testing.T) {
			srv := harness.NewPeer(t)
			serveRequirementsManifest(srv, role, nil, nil)
			_, err := requirementsServed(srv)
			if !errors.Is(err, resolvers.ErrManifestNotExchange) {
				t.Fatalf("err = %v, want ErrManifestNotExchange", err)
			}
		})
	}
}

// The two disappointments this reader does NOT turn into a verdict, asserted rather
// than assumed.
//
// It refuses a document whose VERSION it cannot classify — see the test below — and
// nothing else reaches ErrManifestUnusable. These two are deliberate non-errors, and
// each is a decision another test would not notice being reversed: an off-spec member
// reads as absent so one of them cannot fail a document the endpoint and key faces
// would have read, and a document that does not decode is a transport failure because
// the next fetch may decode. Raising the verdict for either would make this reader
// refuse finally where it currently tolerates or retries.
func TestRequirements_theToleratedDisappointmentsAreNotVerdicts(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		// Both optional members carrying a type the contract does not admit. The
		// version is well formed, so what the row measures is the members alone.
		{"off-spec members", `{"ver":"` + helpers.WellKnownManifestVersion +
			`","role":"ROLE_EXCHANGE","terms_digest":7,` +
			`"account_registration":"not an object"}`},
		{"not JSON at all", `<html>502 Bad Gateway</html>`},
		{"truncated mid-document", `{"role":"ROLE_EXCHANGE","terms_`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := requirementsServed(harness.AnsweringPeer(t, harness.Bytes([]byte(tc.body))))
			if errors.Is(err, resolvers.ErrManifestUnusable) {
				t.Fatalf("err = %v carries ErrManifestUnusable; this reader tolerates "+
					"an off-spec member and retries an undecodable document", err)
			}
		})
	}
}

// TestRequirements_readsPastAnEndpointOfAnotherType: the reader reads its own members
// out of the members every manifest face shares, so an endpoint member of another
// type, which it never reads, does not fail it.
func TestRequirements_readsPastAnEndpointOfAnotherType(t *testing.T) {
	digest := "sha256:" + repeat64("ab")
	body := fmt.Sprintf(`{"ver":%q,"role":"ROLE_EXCHANGE","endpoint":12,"terms_digest":%q}`,
		helpers.WellKnownManifestVersion, digest)
	got, err := requirementsServed(harness.AnsweringPeer(t, harness.Bytes([]byte(body))))
	if err != nil || got.TermsDigest == nil || *got.TermsDigest != digest {
		t.Fatalf("requirements = %+v, %v; want the digest %q", got, err, digest)
	}
}

// proto-JSON lets an enum travel as its number, so a manifest that spells the
// role that way is the same manifest.
func TestRequirements_acceptsTheRoleAsANumber(t *testing.T) {
	body := fmt.Sprintf(`{"ver":%q,"role":2,"endpoint":%q}`, helpers.WellKnownManifestVersion, vectorio.ExchangeURL)
	if _, err := requirementsServed(harness.AnsweringPeer(t, harness.Bytes([]byte(body)))); err != nil {
		t.Fatalf("numeric role refused: %v", err)
	}
}

// A document whose version this reader cannot classify is refused before any other
// member is read — the contract's rule for every consumer of this document, not only
// for the face that reads an endpoint out of it. The digest this reader would
// otherwise return is copied onto a field the request signature covers.
//
// The bare `null` row is here because the three languages used to disagree about it:
// Go reached "not an Exchange" and both ports raised a transport failure, so the same
// bytes were a final refusal in one language and a retry-forever in the other two.
// Reading the version first collapses that: a body with no version is a body with no
// version, whatever else it is.
func TestRequirements_refusesADocumentVersionItCannotClassify(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{"absent", `{"role":"ROLE_EXCHANGE","endpoint":"` + vectorio.ExchangeURL + `"}`},
		{"unrecognised major", `{"ver":"2.0","role":"ROLE_EXCHANGE"}`},
		{"not MAJOR.MINOR", `{"ver":"v1","role":"ROLE_EXCHANGE"}`},
		{"not a string", `{"ver":1,"role":"ROLE_EXCHANGE"}`},
		{"a bare null document", `null`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := requirementsServed(harness.AnsweringPeer(t, harness.Bytes([]byte(tc.body))))
			if !errors.Is(err, resolvers.ErrManifestUnusable) {
				t.Fatalf("err = %v, want it to carry ErrManifestUnusable", err)
			}
			// The seams' vocabularies are disjoint, and this is where that is kept
			// true. Wrapping the inner error instead of formatting it would make the
			// ENDPOINT seam's sentinel reachable here, and a caller classifying
			// against the endpoint contract would then read a registration verdict
			// through it.
			if errors.Is(err, resolvers.ErrManifestVersionRefused) {
				t.Errorf("err = %v carries the endpoint seam's ErrManifestVersionRefused; "+
					"this seam answers with its own verdict", err)
			}
		})
	}
}
