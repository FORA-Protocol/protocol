package resolvers

// The loopback origins and the GET that the guarded-client tests of both of this
// directory's test packages share: package resolvers and the external resolvers_test.
// They sit in a file that declares no test (ADR-003 rule 5), in package resolvers so
// that both packages can name them; what the external one uses is exported. Declared
// in a _test.go file, they are not part of the shipped API.

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// MaxRedirectsForTest is the redirect cap of the package's default clients
// (maxWBARedirects): a client follows this many hops and refuses the next.
const MaxRedirectsForTest = maxWBARedirects

// RedirectChainForTest starts a loopback origin, closed when the test ends, at which
// /n redirects to /(n-1) and terminal serves /0. It returns the URL of a chain of
// hops redirects, which a GET follows hops times before terminal answers.
func RedirectChainForTest(t testing.TB, terminal http.Handler) func(hops int) string {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
		if n <= 0 {
			terminal.ServeHTTP(w, r)
			return
		}
		http.Redirect(w, r, srv.URL+"/"+strconv.Itoa(n-1), http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	return func(hops int) string { return srv.URL + "/" + strconv.Itoa(hops) }
}

// answerOK answers every request 200 with no body.
var answerOK = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })

// plaintextOKOrigin starts a plaintext origin on loopback that answers 200
// (answerOK), closed when the test ends, and returns its URL.
func plaintextOKOrigin(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(answerOK)
	t.Cleanup(srv.Close)
	return srv.URL
}

// GetStatusForTest sends client a GET for target under the test's context and
// returns the final status, closing the body, or the error the GET ended in.
func GetStatusForTest(t testing.TB, client *http.Client, target string) (int, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}
