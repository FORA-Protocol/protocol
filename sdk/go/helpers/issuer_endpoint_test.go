package helpers_test

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

// TestIssuerEndpoint: a site's entitlement_endpoint is used only when it is an https
// URL on the publisher's own host or a listed contributor's, under the one host rule;
// every other endpoint is ignored and refused as no_entitlement_endpoint, with neither
// its userinfo nor its query in the error.
func TestIssuerEndpoint(t *testing.T) {
	publisher := stack.Host(t, hostNews)
	for _, c := range []struct {
		name, endpoint string
		ok             bool
	}{
		{"on the publisher", "https://news.example/fora", true},
		{"on a listed contributor", "https://paywall.example/fora", true},
		{"on a contributor in capitals", "https://PayWall.Example/fora", true},
		{"no endpoint", "", false},
		{"plaintext", "http://paywall.example/fora", false},
		{"on another host", "https://other.example/fora", false},
		{"on a subdomain of the publisher", "https://subs.news.example/fora", false},
		{"on the publisher's other port", "https://news.example:8443/fora", false},
		{"userinfo", "https://user:secret@paywall.example/fora", false},
		{"a query", "https://paywall.example/fora?x=secret", false},
		{"a fragment", "https://paywall.example/fora#x", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := listing(hostPaywall)
			if c.endpoint != "" {
				m.EntitlementEndpoint = proto.String(c.endpoint)
			}
			got, err := helpers.IssuerEndpoint(publisher, m)
			if c.ok {
				if err != nil || got.URL() != c.endpoint || got.Host() != stack.Host(t, strings.Split(c.endpoint, "/")[2]) {
					t.Fatalf("IssuerEndpoint = %+v, %v; want %q", got, err, c.endpoint)
				}
				return
			}
			_ = stack.Refused(t, err, "no_entitlement_endpoint")
			if !got.IsZero() || strings.Contains(err.Error(), "secret") {
				t.Fatalf("IssuerEndpoint = %+v, %v; want the zero endpoint, and no credential or query in the error",
					got, err)
			}
		})
	}
}

// TestOnOrigin: a URI is on the endpoint's origin when both are https on one host and
// port under the one host rule; anything else is not.
func TestOnOrigin(t *testing.T) {
	endpoint := stack.EntitlementEndpoint(t, "https://paywall.example/fora")
	for _, c := range []struct {
		uri  string
		want bool
	}{
		{"https://paywall.example/enroll?code=1", true},
		{"https://PAYWALL.example:443/enroll", true},
		{"http://paywall.example/enroll", false},
		{"https://paywall.example:8443/enroll", false},
		{"https://login.paywall.example/enroll", false},
		{"https://user@paywall.example/enroll", false},
		{"https://paywall.example/enroll#step", false},
		{"javascript:alert(1)", false},
		{"", false},
	} {
		if got := helpers.OnOrigin(endpoint, c.uri); got != c.want {
			t.Errorf("OnOrigin(%q) = %v, want %v", c.uri, got, c.want)
		}
	}
	if helpers.OnOrigin(helpers.EntitlementEndpoint{}, "https://paywall.example/enroll") {
		t.Error("the zero endpoint names no origin")
	}
}
