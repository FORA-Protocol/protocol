package resolvers

// The redirect chain that the guarded-client tests of both of this directory's test
// packages share: package resolvers and the external resolvers_test. It sits in a file
// that declares no test (ADR-003 rule 5), in package resolvers so that both packages can
// name it; what the external one uses is exported. Declared in a _test.go file, it is not
// part of the shipped API.

import (
	"strconv"
	"strings"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

// MaxRedirectsForTest is the redirect cap of the package's default clients
// (maxWBARedirects): a client follows this many hops and refuses the next.
const MaxRedirectsForTest = maxWBARedirects

// RedirectChainForTest starts a peer at which /n redirects to /(n-1) and /0 answers
// terminal. It returns the peer and a function giving the URL of a chain of hops
// redirects, which a GET follows hops times before terminal answers.
func RedirectChainForTest(t testing.TB, terminal harness.Answer) (*harness.Peer, func(hops int) string) {
	t.Helper()
	srv := harness.NewPeer(t)
	srv.AnswerFunc(func(r harness.Request) harness.Answer {
		n, _ := strconv.Atoi(strings.TrimPrefix(r.Path, "/"))
		if n <= 0 {
			return terminal
		}
		return harness.Redirect(srv.URL + "/" + strconv.Itoa(n-1))
	})
	return srv, func(hops int) string { return srv.URL + "/" + strconv.Itoa(hops) }
}
