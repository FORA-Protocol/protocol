package resolvers_test

import (
	"errors"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// TestDiscoverIssuer: the publisher's host comes from the content URL, its fora.json is
// read, and the entitlement_endpoint counts only on the publisher or a listed
// contributor; the manifest the agent's receipt checks read comes back with it.
func TestDiscoverIssuer(t *testing.T) {
	t.Parallel()
	publisher := harness.NewPeer(t, harness.Named("publisher"))
	contributor := harness.NewPeer(t, harness.Named("exchange-a"))
	contributors := []map[string]string{{"domain": contributor.Host}}
	for _, c := range []struct {
		name, endpoint, want string
	}{
		{"on the publisher", publisher.URL + "/fora", ""},
		{"on a listed contributor", contributor.URL + "/fora", ""},
		{"on a host the site does not list", "https://exchange-b.fora.test/fora", "no_entitlement_endpoint"},
		{"none", "", "no_entitlement_endpoint"},
	} {
		t.Run(c.name, func(t *testing.T) {
			extra := map[string]any{"catalog_contributors": contributors}
			if c.endpoint != "" {
				extra["entitlement_endpoint"] = c.endpoint
			}
			publisher.Route(helpers.WellKnownPath, harness.JSON(stack.ManifestDoc("", extra)))
			got, err := resolvers.DiscoverIssuer(t.Context(), publisher.URL+"/articles/1", reading(publisher))
			if c.want != "" {
				_ = stack.Refused(t, err, c.want)
				return
			}
			if err != nil || got.Endpoint.URL() != c.endpoint || got.Publisher.String() != publisher.Host ||
				len(got.Manifest.GetCatalogContributors()) != 1 {
				t.Fatalf("DiscoverIssuer = %+v, %v; want %q", got, err, c.endpoint)
			}
		})
	}
}

// TestDiscoverIssuerRefusals: a content URL that is not https names no publisher, and
// a fora.json of an unsupported version is refused before its endpoint is looked at.
// TestManifestReadsFollowNoRedirect holds its redirect refusal with the other faces'.
func TestDiscoverIssuerRefusals(t *testing.T) {
	t.Parallel()
	old := harness.NewPeer(t)
	old.Route(helpers.WellKnownPath, harness.JSON(map[string]any{"ver": "0.9", "entitlement_endpoint": old.URL + "/f"}))
	if _, err := resolvers.DiscoverIssuer(t.Context(), old.URL+"/a", reading(old)); !errors.Is(err,
		resolvers.ErrManifestVersionRefused) {
		t.Fatalf("an unsupported version: %v, want ErrManifestVersionRefused", err)
	}
	if _, err := resolvers.DiscoverIssuer(t.Context(), "http://publisher.fora.test/a", reading(old)); !errors.Is(err,
		helpers.ErrInvalidHost) {
		t.Fatalf("a plaintext content URL: %v, want ErrInvalidHost", err)
	}
}

// TestDiscoverIssuerReadsLeniently: ver is read before any other member, so a fora.json
// of an unsupported version is refused as such even when another member would not
// decode; a member discovery does not read, served with the wrong type, fails nothing;
// an endpoint served under both its proto and its JSON name is refused as protojson
// refuses a duplicate field, so the site names none; and a body that is not a JSON
// object is a document that cannot be read.
func TestDiscoverIssuerReadsLeniently(t *testing.T) {
	t.Parallel()
	p := harness.NewPeer(t)
	endpoint := p.URL + "/fora"
	for _, c := range []struct {
		name string
		body map[string]any
		want error
	}{
		{"a mistyped member under ver 2.0", map[string]any{
			"ver": "2.0", "entitlement_endpoint": endpoint, "catalog_contributors": "x",
		}, resolvers.ErrManifestVersionRefused},
		{"a mistyped member discovery does not read", map[string]any{
			"ver": helpers.WellKnownManifestVersion, "entitlement_endpoint": endpoint,
			"max_packed_entitlements": "five", "terms_digest": 7,
		}, nil},
		{"the endpoint under both of its names", map[string]any{
			"ver": helpers.WellKnownManifestVersion, "entitlement_endpoint": endpoint, "entitlementEndpoint": endpoint,
		}, helpers.ErrNoEntitlementEndpoint},
	} {
		p.Route(helpers.WellKnownPath, harness.JSON(c.body))
		got, err := resolvers.DiscoverIssuer(t.Context(), p.URL+"/a", reading(p))
		if c.want == nil && (err != nil || got.Endpoint.URL() != endpoint) {
			t.Fatalf("%s: DiscoverIssuer = %+v, %v; want the endpoint %s", c.name, got, err, endpoint)
		}
		if c.want != nil && !errors.Is(err, c.want) {
			t.Fatalf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}
	p.Route(helpers.WellKnownPath, harness.Bytes([]byte(`["not", "an", "object"]`)))
	if _, err := resolvers.DiscoverIssuer(t.Context(), p.URL+"/a", reading(p)); !errors.Is(err,
		resolvers.ErrDirectoryUnavailable) || errors.Is(err, resolvers.ErrManifestVersionRefused) {
		t.Fatalf("a body that is not an object: %v, want ErrDirectoryUnavailable", err)
	}
}
