//go:build peernet

package resolvers_test

// The guarded client's own redirect and status policy, against a live peer on the peer
// network: the client NewGuardedClientWithRootCAs builds, with the address pin and the
// https-only check in place, trusting the run's test CA and nothing else.

import (
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/peernet"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// statusAt GETs url through client and returns the answer's status, closing its body.
func statusAt(t *testing.T, client *http.Client, url string) (int, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	return resp.StatusCode, resp.Body.Close()
}

// redirectVector is one row of the shared redirect-depth corpus.
type redirectVector struct {
	Name    string `json:"name"`
	Hops    int    `json:"hops"`
	Outcome string `json:"outcome"`
}

// loadRedirectCorpus reads the shared redirect-depth corpus and fails if it is empty.
func loadRedirectCorpus(t *testing.T) []redirectVector {
	t.Helper()
	path := filepath.Join("testdata", "ssrf-redirect-vectors.json")
	var doc struct {
		Vectors []redirectVector `json:"vectors"`
	}
	if err := vectorio.Load(path, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Vectors) == 0 {
		t.Fatalf("%s carries no vectors; the replay would assert nothing", path)
	}
	return doc.Vectors
}

// redirectChain is a peer on which /n redirects to /(n-1), and /0 is the terminal 200.
func redirectChain(t *testing.T) *peernet.Peer {
	t.Helper()
	return peernet.Serve(t, func(p *peernet.Peer) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
			if n <= 0 {
				w.WriteHeader(http.StatusOK)
				return
			}
			http.Redirect(w, r, p.URL+"/"+strconv.Itoa(n-1), http.StatusFound)
		})
	})
}

// TestPeerGuardedClientFollowsTheSharedRedirectCorpus drives every row of the shared
// redirect-depth corpus (ssrf-redirect-vectors.json) through a real chain of redirects:
// a chain the row accepts ends in a 200, and one it refuses is refused with the row's
// token, after the cap's hops, the hop past the cap never dialed. The emitter records
// the client's CheckRedirect answer; this is the real-dial confirmation that the client
// applies it, so no future change silently inherits net/http's larger default.
func TestPeerGuardedClientFollowsTheSharedRedirectCorpus(t *testing.T) {
	for _, v := range loadRedirectCorpus(t) {
		t.Run(v.Name, func(t *testing.T) {
			peer := redirectChain(t)
			status, err := statusAt(t, resolvers.NewGuardedClientWithRootCAs(peer.RootCAs),
				peer.URL+"/"+strconv.Itoa(v.Hops))
			if got := vectorio.Outcome(helpers.RefusalReason(err)); got != v.Outcome {
				t.Fatalf("a chain of %d redirects answered %d, %v (%s); want %s", v.Hops, status, err, got, v.Outcome)
			}
			if v.Outcome == vectorio.Accepted && status != http.StatusOK {
				t.Fatalf("a chain of %d redirects answered %d; want it followed to the 200", v.Hops, status)
			}
			if got, want := len(peer.Paths()), min(v.Hops, redirectCap(t))+1; got != want {
				t.Fatalf("the peer saw %v, want %d requests", peer.Paths(), want)
			}
		})
	}
}

// redirectCap is the longest chain the shared redirect-depth corpus follows.
func redirectCap(t *testing.T) int {
	t.Helper()
	longest := -1
	for _, v := range loadRedirectCorpus(t) {
		if v.Outcome == vectorio.Accepted {
			longest = max(longest, v.Hops)
		}
	}
	return longest
}

// TestPeerGuardedClientRefusesARedirectHopItDoesNotTake: a redirect whose Location carries
// credentials is refused with redirect_refused, net/http would otherwise send them as the
// hop's Basic credentials; and one whose Location does not parse is refused with
// malformed_url. Neither target is dialed. The Python and TypeScript peer suites refuse
// the same two (test_peer_guarded_redirects.py, resolvers-guarded-redirects.peer.test.ts).
func TestPeerGuardedClientRefusesARedirectHopItDoesNotTake(t *testing.T) {
	for _, c := range []struct {
		name, want string
		location   func(*peernet.Peer) string
	}{
		{"credentials", "refused:redirect_refused", func(p *peernet.Peer) string {
			return "https://user:secret@" + p.Host + "/0"
		}},
		{"unparseable", "refused:malformed_url", func(*peernet.Peer) string { return "https://[::1/" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			peer := peernet.Serve(t, func(p *peernet.Peer) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path != "/start" {
						w.WriteHeader(http.StatusOK)
						return
					}
					w.Header().Set("Location", c.location(p))
					w.WriteHeader(http.StatusFound)
				})
			})
			_, err := statusAt(t, resolvers.NewGuardedClientWithRootCAs(peer.RootCAs), peer.URL+"/start")
			if got := vectorio.Outcome(helpers.RefusalReason(err)); got != c.want {
				t.Fatalf("the redirect was answered %v (%s), want %s", err, got, c.want)
			}
			if got := peer.Paths(); !slices.Equal(got, []string{"/start"}) {
				t.Fatalf("the peer saw %v, want only the redirecting request", got)
			}
		})
	}
}

// TestPeerGuardedClientAnswersARedirectWithNoLocation: a 302 with no Location names no
// target, so the guarded client answers it rather than refusing it, as the Python and
// TypeScript guarded clients do.
func TestPeerGuardedClientAnswersARedirectWithNoLocation(t *testing.T) {
	peer := peernet.Answering(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusFound) })
	status, err := statusAt(t, resolvers.NewGuardedClientWithRootCAs(peer.RootCAs), peer.URL+"/start")
	if err != nil || status != http.StatusFound {
		t.Fatalf("a 302 with no Location answered %d, %v; want the 302", status, err)
	}
}

// TestPeerGuardedClientRefusesARedirectIntoEachReservedAddress: the first hop is a
// peer, on an address the guard passes, and it redirects to each refused row of the
// shared address corpus. The guarded client dials the second hop through the same
// guarded transport, so each is refused at that dial with the row's token, and only the
// redirecting request reaches the peer. The Python and TypeScript peer suites follow the
// same redirects (test_peer_guarded_redirects.py, resolvers-guarded-redirects.peer.test.ts).
func TestPeerGuardedClientRefusesARedirectIntoEachReservedAddress(t *testing.T) {
	rows := resolvers.ReservedRows(t)
	targets := make(map[string]string, len(rows))
	for i, row := range rows {
		targets["/to/"+strconv.Itoa(i)] = resolvers.ReservedURL(row.Addr, "443") + "latest/"
	}
	peer := peernet.Answering(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targets[r.URL.Path], http.StatusFound)
	})
	client := resolvers.NewGuardedClientWithRootCAs(peer.RootCAs)
	want := make([]string, 0, len(rows))
	for i, row := range rows {
		path := "/to/" + strconv.Itoa(i)
		want = append(want, path)
		_, err := statusAt(t, client, peer.URL+path)
		if got := vectorio.Outcome(helpers.RefusalReason(err)); got != row.Outcome {
			t.Errorf("a redirect into %s (%s) was answered %v (%s), want %s",
				row.Addr, targets[path], err, got, row.Outcome)
		}
	}
	if got := peer.Paths(); !slices.Equal(got, want) {
		t.Errorf("the peer saw %v, want each redirecting request once: %v", got, want)
	}
}

// TestPeerGuardedClientSurfacesNon2xx: a non-2xx directory response must surface as an
// ordinary (StatusCode, nil-error) response, never a transport error: the read
// classifies the status itself (a 404 is ErrDocumentNotFound and a 5xx is not, both
// wrapped with ErrDirectoryUnavailable, and neither is an unknown key). Parity with the
// Python (fetch_soft→None / fetch_strict→outage) and TS (fetchStrict→DirectoryUnavailable)
// non-2xx behavioral tests; Go's path is stock net/http, so this locks the contract
// rather than guarding custom wiring (the non-2xx crash that motivated this suite was
// Python's hand-built opener).
func TestPeerGuardedClientSurfacesNon2xx(t *testing.T) {
	peer := peernet.Serve(t, peernet.NotFound)

	status, err := statusAt(t, resolvers.NewGuardedClientWithRootCAs(peer.RootCAs), peer.URL)
	if err != nil {
		t.Fatalf("non-2xx surfaced as a transport error, want a 404 response: %v", err)
	}
	if status != http.StatusNotFound {
		t.Fatalf("StatusCode = %d, want 404", status)
	}
}

// TestPeerGuardedClientRefusesRedirectScheme: a 302 into a scheme other than https (ftp,
// or plaintext http) must be refused by CheckRedirect BEFORE any dial to it: the guard is
// a deny-by-default scheme allowlist, not an ftp-specific block. The Python and
// TypeScript peer suites refuse a redirect to plaintext http through their guarded
// clients the same way (test_peer_guarded_redirects.py,
// resolvers-guarded-redirects.peer.test.ts). The redirect target is never contacted.
func TestPeerGuardedClientRefusesRedirectScheme(t *testing.T) {
	for _, target := range []string{"ftp://ftp.internal.example/secret", "http://plain.internal.example/secret"} {
		peer := peernet.Answering(t, http.RedirectHandler(target, http.StatusFound).ServeHTTP)
		_, err := statusAt(t, resolvers.NewGuardedClientWithRootCAs(peer.RootCAs), peer.URL)
		if err == nil {
			t.Fatalf("guarded client followed a redirect to %s — CheckRedirect did not fire", target)
		}
		if reason := helpers.RefusalReason(err); reason != "scheme_refused" {
			t.Fatalf("redirect to %s refused with %q (%v), want the redirect scheme check's scheme_refused",
				target, reason, err)
		}
	}
}
