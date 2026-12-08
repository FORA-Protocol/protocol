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
		{"the directory's host and a path", func(h string) string { return "https://" + h + wbaRevocationPath }, ""},
		{"the host in capitals", func(h string) string { return "https://" + strings.ToUpper(h) + wbaRevocationPath }, ""},
		{"plaintext http", func(h string) string { return "http://" + h + wbaRevocationPath }, unevaluated},
		{"a subdomain", func(string) string { return "https://lists.peer.fora.test" + wbaRevocationPath }, unevaluated},
		{"another host", func(string) string { return "https://exchange.fora.test" + wbaRevocationPath }, unevaluated},
		{"port 443 written out", func(h string) string { return "https://" + h + ":443" + wbaRevocationPath }, unevaluated},
		{"userinfo", func(h string) string { return "https://user@" + h + wbaRevocationPath }, unevaluated},
		{"a query", func(h string) string { return "https://" + h + wbaRevocationPath + "?v=1" }, unevaluated},
		{"an empty query", func(h string) string { return "https://" + h + wbaRevocationPath + "?" }, unevaluated},
		{"a fragment", func(h string) string { return "https://" + h + wbaRevocationPath + "#f" }, unevaluated},
		{"no path", func(h string) string { return "https://" + h }, unevaluated},
		{"the root path", func(h string) string { return "https://" + h + "/" }, unevaluated},
	} {
		t.Run(c.name, func(t *testing.T) {
			fx := newWBAFixture(t, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour), harness.OnPort443())
			list := marshalRevocation(wbaAnchor)
			fx.origin.setRevocation(list)
			fx.origin.Route("/", harness.Bytes(list).WithHeader("Content-Type", "application/json"))
			sub := newWBAOrigin(t, harness.Named("lists.peer"), harness.OnPort443())
			sub.setRevocation(list)
			other := newWBAOrigin(t, harness.Named("exchange"), harness.OnPort443())
			other.setRevocation(list)
			fx.origin.setWBA(marshalWBAWithRevocation(fx.jwk, c.url(fx.origin.Host)))
			_, err := wbaResolver(fx.origin.Trust).Resolve(fx.ctx(), fx.tp)
			if c.want == "" {
				if err != nil {
					t.Fatalf("Resolve: %v", err)
				}
				return
			}
			_ = stack.Refused(t, err, c.want)
			if read := listReads(fx.origin, sub, other); read != 0 {
				t.Fatalf("a refused revocation_url was read %d times", read)
			}
		})
	}
}

// TestWBAKeyResolver_ARevocationListIsReadWithNoRedirect: a list that answers with a
// redirect, even to a list on the same origin, is a first read that failed, so the
// directory is a discovery failure and the list the redirect names is never read.
func TestWBAKeyResolver_ARevocationListIsReadWithNoRedirect(t *testing.T) {
	fx := newWBAFixture(t, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour), harness.OnPort443())
	fx.origin.setWBA(marshalWBAWithRevocation(fx.jwk, fx.origin.URL+"/moved"))
	fx.origin.Route("/moved", harness.Redirect(fx.origin.revocationURL()))
	fx.origin.setRevocation(marshalRevocation(wbaAnchor))
	_, err := wbaResolver(fx.origin.Trust).Resolve(fx.ctx(), fx.tp)
	_ = stack.Refused(t, err, unevaluated)
	if !slices.Contains(fx.origin.Paths(), "/moved") {
		t.Fatal("the list was never asked for")
	}
	if read := listReads(fx.origin); read != 0 {
		t.Fatalf("the list the redirect names was read %d times", read)
	}
}

// unevaluated is the token of a directory whose revocation list was never read.
const unevaluated = "revocation_unevaluated"

// listReads counts the requests the origins received for a revocation list: at the list
// path, or at the root.
func listReads(origins ...*wbaOrigin) int {
	n := 0
	for _, o := range origins {
		for _, p := range o.Paths() {
			if p == wbaRevocationPath || p == "/" {
				n++
			}
		}
	}
	return n
}

// TestWBAKeyResolver_ADirectoryOffPort443NamesNoList: a directory served on a port other
// than 443 cannot keep its list on its origin, so a revocation_url on its own host and
// port is a discovery failure too.
func TestWBAKeyResolver_ADirectoryOffPort443NamesNoList(t *testing.T) {
	t.Parallel()
	fx := newWBAFixture(t, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
	if !strings.Contains(fx.origin.Host, ":") {
		t.Fatalf("precondition: the origin %s serves on its default port", fx.origin.Host)
	}
	fx.origin.setWBA(marshalWBAWithRevocation(fx.jwk, fx.origin.revocationURL()))
	fx.origin.setRevocation(marshalRevocation(wbaAnchor))
	_, err := wbaResolver(fx.origin.Trust).Resolve(fx.ctx(), fx.tp)
	_ = stack.Refused(t, err, unevaluated)
}
