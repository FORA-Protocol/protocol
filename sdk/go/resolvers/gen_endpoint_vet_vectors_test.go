package resolvers

// Endpoint-vet golden-vector emitter.
//
// The rule this locks is normative — WellKnownManifest.endpoint states it as a
// MUST — and it composes two things that are decided elsewhere: the anchor
// predicate (corpus-locked next door, in helpers/testdata/host-rule-vectors.json)
// and a refusal of userinfo. The composition needs its own corpus because the
// refusal is not the sum of its parts: an endpoint can be perfectly anchored and
// still be one no consumer may dial, and the shape that proved it is the one
// where the two halves used to read the reference differently.
//
// It sits in the resolvers package because the rule it emits is in an internal
// package this one already imports.
//
// It only compares (it asserts the committed file matches a fresh emit); a mismatch leaves
// a .got file beside the corpus (vectorio.Check). TEST INFRASTRUCTURE.

import (
	"path/filepath"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// endpointVetVector is one Vet case: the host that SERVED the manifest, the
// endpoint that manifest advertised, and whether the rule refuses to hand it
// back, as the outcome: "accepted", or "refused:endpoint_refused". It carries no reason
// string on purpose — the three languages phrase
// their errors in their own vocabularies, and pinning prose would make the corpus
// a translation test instead of a rule test.
type endpointVetVector struct {
	Name     string `json:"name"`
	Host     string `json:"host"`
	Endpoint string `json:"endpoint"`
	Outcome  string `json:"outcome"`
}

// buildEndpointVetVectors enumerates what a manifest may advertise about itself.
//
// The credential cases are the reason this corpus exists in the shape it does.
// A consumer that refuses only the spelled-out https://user:pass@host form has
// refused a spelling, not a credential: the same value with no scheme is what a
// plain URL parse in all three languages reads as something other than an
// authority, and it reaches the anchor check as the very host it claims to be.
func buildEndpointVetVectors(t *testing.T) []endpointVetVector {
	t.Helper()
	const host = "exchange.example"
	cases := []struct {
		name     string
		host     string
		endpoint string
		want     bool
	}{
		// Accepted: the Exchange advertising itself, or one of its own subdomains.
		{"self", host, "https://exchange.example/v1", false},
		{"subdomain", host, "https://api.exchange.example/v1", false},
		{"default_port_written_out", host, "https://exchange.example:443/v1", false},
		{"non_default_port_on_both_sides", "exchange.example:8443", "https://exchange.example:8443/v1", false},
		{"schemeless_endpoint", host, "exchange.example/v1", false},
		{"plaintext_on_a_plaintext_anchor", "exchange.example:80", "http://exchange.example:80/v1", false},

		// Refused: not this Exchange.
		{"unrelated_host", host, "https://cdn.other.example/v1", true},
		{"label_boundary_trick", host, "https://evil-exchange.example/v1", true},
		{"parent_of_the_serving_host", "api.exchange.example", "https://exchange.example/v1", true},
		{"another_port", host, "https://exchange.example:8443/v1", true},
		{"subdomain_on_another_port", host, "https://api.exchange.example:8443/v1", true},

		// Refused: credentials. The host comparison reads past a user:password, so
		// without this the endpoint would pass and the HTTP client would stamp an
		// Authorization header the SDK never chose — on a leg that already carries
		// the caller's own signature.
		{"userinfo", host, "https://user:pass@exchange.example/v1", true},
		{"userinfo_without_a_password", host, "https://user@exchange.example/v1", true},
		{"schemeless_userinfo", host, "user:pass@exchange.example/v1", true},
		{"schemeless_userinfo_no_path", host, "user:pass@exchange.example", true},
		{"userinfo_on_a_subdomain", host, "https://user:pass@api.exchange.example/v1", true},

		// Refused: not a reference a host can be read out of at all.
		//
		// An EMPTY endpoint is deliberately absent. It is not a value this rule
		// refuses — it is "no endpoint advertised", a separate verdict with its own
		// error class, and every resolver answers it before the rule is consulted.
		// Carrying it here would let a replay driven through the resolver pass on the
		// wrong refusal, which is exactly what it did.
		{"no_authority", host, "/v1", true},
		{"control_character", host, "https://exchange.example\n/v1", true},
		{"unusable_serving_host", "", "https://exchange.example/v1", true},

		// Accepted: ordinary endpoints that a whole-reference escape refusal broke.
		// Each is on the serving host, on the same port, carrying no credential —
		// conformant under the rule the proto states, and refused by two of three
		// SDKs until the escape check was scoped to the component it is about.
		{"escape_in_query", host, "https://exchange.example/v1?q=a%20b", false},
		{"escape_in_path", host, "https://exchange.example/p%41th", false},
		{"malformed_escape_in_query", host, "https://exchange.example/v1?q=%zz", false},

		// An "@" beyond the authority is not a credential. This is the case the
		// duplicated authority scan was supposed to get right and nothing tested:
		// collapsing that scan to a bare "contains @" left every suite green.
		{"at_sign_in_the_path", host, "https://exchange.example/v1@x", false},

		// Refused: the reference cannot be read the way the oracle reads it. Each of
		// these is on the serving host and carries no credential once it is read, so
		// being unreadable is its one fault. A backslash in the userinfo is not here:
		// read past it, the value carries userinfo or names another host, a second
		// fault, so it is left to the host_of and host_anchored corpora.
		{"malformed_escape_in_path", host, "https://exchange.example/p%zzth", true},
		// Read as a schemeless value or past the separator, the host is the serving
		// host either way.
		{"separator_in_a_path_segment", host, "exchange.example/x://exchange.example", true},
		{"scheme_starting_with_a_digit", host, "1https://exchange.example/", true},
		{"malformed_escape_in_fragment", host, "https://exchange.example/v1#%zz", true},
		{"query_inside_a_fragment_is_still_a_fragment", host, "https://exchange.example/v1#a?b=%zz", true},
		{"escape_in_fragment", host, "https://exchange.example/v1#%25", false},
	}
	out := make([]endpointVetVector, 0, len(cases))
	for _, c := range cases {
		err := vetAdvertisedEndpoint(c.host, c.endpoint)
		refused := err != nil
		if refused != c.want {
			t.Fatalf("endpoint_vet vector %s: oracle refused=%v, intended=%v (host=%q endpoint=%q)",
				c.name, refused, c.want, c.host, c.endpoint)
		}
		out = append(out, endpointVetVector{
			Name: c.name, Host: c.host, Endpoint: c.endpoint, Outcome: vectorio.OutcomeOf(t, c.name, err, helpers.RefusalReason),
		})
	}
	return out
}

// TestGenerateEndpointVetVectors emits the endpoint-vet golden corpus. It only compares; a
// mismatch leaves a .got file beside the corpus (vectorio.Check).
func TestGenerateEndpointVetVectors(t *testing.T) {
	doc := map[string]any{"endpoint_vet": buildEndpointVetVectors(t)}
	vectorio.Require(t, filepath.Join("testdata", "endpoint-vet-vectors.json"), doc)
}
