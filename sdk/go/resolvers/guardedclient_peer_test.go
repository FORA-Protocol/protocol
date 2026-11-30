//go:build peernet

package resolvers_test

// The guarded client's own redirect and status policy, against a live peer on the peer
// network: the client NewGuardedClientWithRootCAs builds, with the address pin and the
// https-only check in place, trusting the run's test CA and nothing else.

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/peernet"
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
	Refused bool   `json:"refused"`
}

// loadRedirectCorpus reads the shared redirect-depth corpus and fails if it is empty.
func loadRedirectCorpus(t *testing.T) []redirectVector {
	t.Helper()
	path := filepath.Join("testdata", "ssrf-redirect-vectors.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var doc struct {
		Vectors []redirectVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse %s: %v", path, err)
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
// a chain of the row's hops ends in a 200 when the row is followed, and is refused with
// the guard's error when it is not. The emitter checks the cap's predicate against the
// rows; this is the real-dial confirmation that the client applies it, so no future
// change silently inherits net/http's larger default.
func TestPeerGuardedClientFollowsTheSharedRedirectCorpus(t *testing.T) {
	peer := redirectChain(t)
	client := resolvers.NewGuardedClientWithRootCAs(peer.RootCAs)
	for _, v := range loadRedirectCorpus(t) {
		t.Run(v.Name, func(t *testing.T) {
			status, err := statusAt(t, client, peer.URL+"/"+strconv.Itoa(v.Hops))
			switch {
			case v.Refused && (err == nil || !strings.Contains(err.Error(), "SSRF guard")):
				t.Fatalf("a chain of %d redirects returned %d, %v; want the guard's refusal", v.Hops, status, err)
			case !v.Refused && (err != nil || status != http.StatusOK):
				t.Fatalf("a chain of %d redirects returned %d, %v; want it followed to the 200", v.Hops, status, err)
			}
		})
	}
}

// TestPeerGuardedClientRefusesARedirectIntoEachReservedAddress: the first hop is a
// peer, on an address the guard passes, and it redirects to each refused row of the
// shared address corpus. The guarded client dials the second hop through the same
// guarded transport, so each is refused at that dial with the row's token, and only the
// redirecting request reaches the peer. The Python and TypeScript peer suites follow the
// same redirects (test_peer_guarded_redirects.py, resolvers-guarded-redirects.peer.test.ts).
func TestPeerGuardedClientRefusesARedirectIntoEachReservedAddress(t *testing.T) {
	rows := reservedRows(t)
	targets := make(map[string]string, len(rows))
	for i, row := range rows {
		addr, err := netip.ParseAddr(row.Addr)
		if err != nil {
			t.Fatalf("parse the corpus address %q: %v", row.Addr, err)
		}
		// netip brackets an IPv6 literal and keeps its zone; url escapes the zone's "%".
		target := url.URL{Scheme: "https", Host: netip.AddrPortFrom(addr, 443).String(), Path: "/latest/"}
		targets["/to/"+strconv.Itoa(i)] = target.String()
	}
	peer := peernet.Serve(t, func(*peernet.Peer) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, targets[r.URL.Path], http.StatusFound)
		})
	})
	client := resolvers.NewGuardedClientWithRootCAs(peer.RootCAs)
	want := make([]string, 0, len(rows))
	for i, row := range rows {
		path := "/to/" + strconv.Itoa(i)
		want = append(want, path)
		_, err := statusAt(t, client, peer.URL+path)
		if got := "refused:" + helpers.RefusalReason(err); got != row.Outcome {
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
		peer := peernet.Serve(t, func(*peernet.Peer) http.Handler {
			return http.RedirectHandler(target, http.StatusFound)
		})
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
