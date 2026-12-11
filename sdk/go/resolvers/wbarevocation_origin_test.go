package resolvers_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

// TestWBAKeyResolver_RevocationURLOnTheDirectorysOrigin pins the profile 1.1 rule on a
// revocation_url: "https://", then the directory's host, then a path, and nothing else.
// The directory serves on port 443, and a list is served at every place a row's URL can
// reach: the directory's own list path and root, a subdomain of its host (lists.peer)
// and another host (exchange). So only the rule decides: the valid URL resolves the key,
// and each other form is a discovery failure refused as revocation_unevaluated, with no
// list read. No row runs in parallel: the origins serve on port 443.
func TestWBAKeyResolver_RevocationURLOnTheDirectorysOrigin(t *testing.T) {
	for _, c := range []struct {
		name string
		url  func(host string) string
		want string
	}{
		{"the directory's host and a path", func(h string) string { return "https://" + h + stack.RevocationPath }, ""},
		{"the host in capitals", func(h string) string { return "https://" + strings.ToUpper(h) + stack.RevocationPath }, ""},
		{"plaintext http", func(h string) string { return "http://" + h + stack.RevocationPath }, unevaluated},
		{"a subdomain", func(string) string { return "https://lists.peer.fora.test" + stack.RevocationPath }, unevaluated},
		{"another host", func(string) string { return "https://exchange.fora.test" + stack.RevocationPath }, unevaluated},
		{
			"port 443 written out", func(h string) string { return "https://" + h + ":443" + stack.RevocationPath },
			unevaluated,
		},
		{"userinfo", func(h string) string { return "https://user@" + h + stack.RevocationPath }, unevaluated},
		{"a query", func(h string) string { return "https://" + h + stack.RevocationPath + "?v=1" }, unevaluated},
		{"an empty query", func(h string) string { return "https://" + h + stack.RevocationPath + "?" }, unevaluated},
		{"a fragment", func(h string) string { return "https://" + h + stack.RevocationPath + "#f" }, unevaluated},
		{"no path", func(h string) string { return "https://" + h }, unevaluated},
		{"the root path", func(h string) string { return "https://" + h + "/" }, unevaluated},
	} {
		t.Run(c.name, func(t *testing.T) {
			fx := newWBAFixture(t, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour), harness.OnPort443())
			list := marshalRevocation(wbaAnchor)
			fx.origin.Revocations(list)
			fx.origin.Route("/", harness.Bytes(list).WithHeader("Content-Type", "application/json"))
			sub := stack.NewOrigin(t, harness.Named("lists.peer"), harness.OnPort443())
			sub.Revocations(list)
			other := stack.NewOrigin(t, harness.Named("exchange"), harness.OnPort443())
			other.Revocations(list)
			fx.origin.Directory(marshalWBAWithRevocation(fx.jwk, c.url(fx.origin.Host)))
			_, err := wbaResolver(fx.origin.Trust).Resolve(fx.ctx(), fx.tp)
			if c.want == "" {
				if err != nil {
					t.Fatalf("Resolve: %v", err)
				}
				return
			}
			_ = stack.Refused(t, err, c.want)
			read := fx.origin.RevocationHits() + sub.RevocationHits() + other.RevocationHits()
			if read != 0 || slices.Contains(fx.origin.Paths(), "/") {
				t.Fatalf("a refused revocation_url was read: %d list reads, paths %v", read, fx.origin.Paths())
			}
		})
	}
}

// TestWBAKeyResolver_ARevocationListIsReadWithNoRedirect: a list that answers with a
// redirect, even to a list on the same origin, is a first read that failed, so the
// directory is a discovery failure and the list the redirect names is never read.
func TestWBAKeyResolver_ARevocationListIsReadWithNoRedirect(t *testing.T) {
	fx := newWBAFixture(t, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour), harness.OnPort443())
	fx.origin.Directory(marshalWBAWithRevocation(fx.jwk, fx.origin.URL+"/moved"))
	fx.origin.Route("/moved", harness.Redirect(fx.origin.RevocationURL()))
	fx.origin.Revocations(marshalRevocation(wbaAnchor))
	_, err := wbaResolver(fx.origin.Trust).Resolve(fx.ctx(), fx.tp)
	_ = stack.Refused(t, err, unevaluated)
	if !slices.Contains(fx.origin.Paths(), "/moved") {
		t.Fatal("the list was never asked for")
	}
	if read := fx.origin.RevocationHits(); read != 0 {
		t.Fatalf("the list the redirect names was read %d times", read)
	}
}

// unevaluated is the token of a directory whose revocation list was never read.
const unevaluated = "revocation_unevaluated"

// TestWBAKeyResolver_ADirectoryOffPort443NamesNoList: a directory served on a port other
// than 443 cannot keep its list on its origin, so a revocation_url on its own host and
// port is a discovery failure too.
func TestWBAKeyResolver_ADirectoryOffPort443NamesNoList(t *testing.T) {
	t.Parallel()
	fx := newWBAFixture(t, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
	if !strings.Contains(fx.origin.Host, ":") {
		t.Fatalf("precondition: the origin %s serves on its default port", fx.origin.Host)
	}
	fx.origin.Directory(marshalWBAWithRevocation(fx.jwk, fx.origin.RevocationURL()))
	fx.origin.Revocations(marshalRevocation(wbaAnchor))
	_, err := wbaResolver(fx.origin.Trust).Resolve(fx.ctx(), fx.tp)
	_ = stack.Refused(t, err, unevaluated)
}
