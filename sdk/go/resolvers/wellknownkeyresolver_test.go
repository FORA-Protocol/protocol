package resolvers_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// servedKeys starts a peer that answers every path with the key set of keys.
func servedKeys(t *testing.T, keys map[string]ed25519.PublicKey) *harness.Peer {
	t.Helper()
	return harness.AnsweringPeer(t, jwksAnswer(keys))
}

func TestWellKnownKeyResolver_fetchCacheMiss(t *testing.T) {
	pub := harness.Key(t, "wellknown-cache-miss").Public
	srv := servedKeys(t, map[string]ed25519.PublicKey{"ex.v1": pub})

	r := resolvers.NewWellKnownKeyResolver(srv.URL, resolvers.WellKnownOptions{TTL: time.Hour, RootCAs: srv.Trust})
	got, err := r.Resolve(context.Background(), "ex.v1")
	if err != nil || !got.Equal(pub) {
		t.Fatalf("resolve: %v", err)
	}
	// Second resolve is cached — no extra fetch.
	if _, err := r.Resolve(context.Background(), "ex.v1"); err != nil {
		t.Fatal(err)
	}
	if hits := len(srv.Requests()); hits != 1 {
		t.Errorf("fetch hits = %d, want 1 (cached)", hits)
	}
	// Unknown kid (within cache) does not refetch and is unknown.
	if _, err := r.Resolve(context.Background(), "nope"); !errors.Is(err, helpers.ErrUnknownKey) {
		t.Errorf("unknown kid err = %v", err)
	}
}

func TestWellKnownKeyResolver_ttlRefresh(t *testing.T) {
	pub := harness.Key(t, "wellknown-ttl-refresh").Public
	srv := servedKeys(t, map[string]ed25519.PublicKey{"ex.v1": pub})

	clock := harness.NewClock(t)
	r := resolvers.NewWellKnownKeyResolver(srv.URL, resolvers.WellKnownOptions{
		TTL:     time.Minute,
		Now:     clock.Now,
		RootCAs: srv.Trust,
	})
	if _, err := r.Resolve(context.Background(), "ex.v1"); err != nil {
		t.Fatal(err)
	}
	clock.Advance(2 * time.Minute) // expire the cache
	if _, err := r.Resolve(context.Background(), "ex.v1"); err != nil {
		t.Fatal(err)
	}
	if hits := len(srv.Requests()); hits != 2 {
		t.Errorf("fetch hits = %d, want 2 (TTL expired → refetch)", hits)
	}
}

func TestWellKnownKeyResolver_allowlist(t *testing.T) {
	pub := harness.Key(t, "wellknown-allowlist").Public
	srv := servedKeys(t, map[string]ed25519.PublicKey{"ex.v1": pub})
	r := resolvers.NewWellKnownKeyResolver(srv.URL, resolvers.WellKnownOptions{
		Allow:   func(k string) bool { return k == "allowed" },
		RootCAs: srv.Trust,
	})
	if _, err := r.Resolve(context.Background(), "ex.v1"); !errors.Is(err, helpers.ErrUnknownKey) {
		t.Errorf("disallowed key err = %v, want ErrUnknownKey", err)
	}
}

// The manifest version gate belongs to the two MANIFEST faces, and this is not one
// of them. A key document is a plain JWK Set: it carries no WellKnownManifest.ver,
// and one that happens to carry a `ver` those faces would refuse still resolves keys.
// This pins that decision — moving the gate into the shared fetch fails here.
func TestWellKnownKeyResolver_isNotGatedOnAManifestVersion(t *testing.T) {
	pub := harness.Key(t, "wellknown-not-gated").Public
	x := base64.RawURLEncoding.EncodeToString(pub)
	for _, tc := range []struct{ name, verMember string }{
		{"no ver", ""},
		{"unrecognised major", `"ver":"2.0",`},
		{"non-string ver", `"ver":1,`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := harness.AnsweringPeer(t, harness.Bytes([]byte(fmt.Sprintf(
				`{%s"keys":[{"kid":"ex.v1","kty":"OKP","crv":"Ed25519","x":%q}]}`,
				tc.verMember,
				x,
			))))
			r := resolvers.NewWellKnownKeyResolver(srv.URL, resolvers.WellKnownOptions{TTL: time.Hour, RootCAs: srv.Trust})
			got, err := r.Resolve(context.Background(), "ex.v1")
			if err != nil || !got.Equal(pub) {
				t.Fatalf("resolve = %v, %v; a key document is not gated on a manifest version", got, err)
			}
		})
	}
}

// The resolver's default client follows the redirect cap the SDK's other default
// clients apply: a chain of as many redirects as the cap reaches the key set, and a
// chain of one more is refused for its length, with redirect_refused.
func TestWellKnownKeyResolver_defaultCapsRedirects(t *testing.T) {
	t.Parallel()
	pub := harness.Key(t, "wellknown-redirects").Public
	srv, chain := resolvers.RedirectChainForTest(t, jwksAnswer(map[string]ed25519.PublicKey{"ex.v1": pub}))

	opts := resolvers.WellKnownOptions{RootCAs: srv.Trust}
	r := resolvers.NewWellKnownKeyResolver(chain(resolvers.MaxRedirectsForTest), opts)
	if got, err := r.Resolve(context.Background(), "ex.v1"); err != nil || !got.Equal(pub) {
		t.Fatalf("%d redirects: resolve = %v, %v; want the key", resolvers.MaxRedirectsForTest, got, err)
	}
	r = resolvers.NewWellKnownKeyResolver(chain(resolvers.MaxRedirectsForTest+1), opts)
	if _, err := r.Resolve(context.Background(), "ex.v1"); helpers.RefusalReason(err) != "redirect_refused" {
		t.Fatalf("%d redirects: resolve err = %v, want the redirect_refused refusal", resolvers.MaxRedirectsForTest+1, err)
	}
}

// The resolver's default client refuses a redirect whose Location carries credentials,
// with redirect_refused, and one whose Location does not parse, with malformed_url, as the
// guarded client does; neither target is requested.
func TestWellKnownKeyResolver_defaultRefusesARedirectHop(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		location func(origin string) string
		want     string
	}{
		"credentials": {
			func(o string) string { return strings.Replace(o, "://", "://user:secret@", 1) + "/0" },
			"redirect_refused",
		},
		"unparseable": {func(string) string { return "https://[::1/" }, "malformed_url"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := harness.NewPeer(t)
			srv.Route("/start", harness.Redirect(c.location(srv.URL)))
			r := resolvers.NewWellKnownKeyResolver(srv.URL+"/start", resolvers.WellKnownOptions{RootCAs: srv.Trust})
			if _, err := r.Resolve(context.Background(), "ex.v1"); helpers.RefusalReason(err) != c.want {
				t.Fatalf("resolve err = %v, want the %s refusal", err, c.want)
			}
			if paths := srv.Paths(); !slices.Equal(paths, []string{"/start"}) {
				t.Fatalf("the origin saw %v, want only the redirecting request", paths)
			}
		})
	}
}

// The resolver's default client refuses a redirect that steps down from https to
// plaintext http, with scheme_refused, before the plaintext target is dialed: an on-path
// party could answer for the origin there. The plaintext target is a blocked server, which
// fails the test if it sees a connection.
func TestWellKnownKeyResolver_defaultRefusesAStepDownToHTTP(t *testing.T) {
	t.Parallel()
	plain := harness.NewBlocked(t, harness.Plain())
	origin := harness.AnsweringPeer(t, harness.Redirect(plain.URL+"/jwks.json"))

	r := resolvers.NewWellKnownKeyResolver(origin.URL+"/start", resolvers.WellKnownOptions{RootCAs: origin.Trust})
	_, err := r.Resolve(context.Background(), "ex.v1")
	if helpers.RefusalReason(err) != "scheme_refused" {
		t.Fatalf("resolve err = %v, want the scheme_refused refusal", err)
	}
	origin.Reached(t, "/start", err)
	if n := plain.Connections(); n != 0 {
		t.Fatalf("the plaintext target was reached %d times", n)
	}
}

// The resolver's default client gives up on an origin that never answers after the
// ten seconds the SDK's other default clients allow, on its own: the error is a
// timeout, and the caller's context, which allows longer, is still live when the call
// returns. The timeout is read from the error's Timeout method, not its text: net/http
// names Client.Timeout only when its own timer wins the race with the deadline it set
// on the request, which a transport wrapping the dialer's can lose under load.
func TestWellKnownKeyResolver_defaultTimesOut(t *testing.T) {
	t.Parallel()
	srv := harness.NewPeer(t)
	srv.Serve(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	start := harness.Wall()
	_, err := resolvers.NewWellKnownKeyResolver(srv.URL, resolvers.WellKnownOptions{RootCAs: srv.Trust}).
		Resolve(ctx, "ex.v1")
	elapsed := time.Since(start)
	var timeout interface{ Timeout() bool }
	if !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("resolve err = %v, want the client's own timeout", err)
	}
	if ctx.Err() != nil || elapsed < 10*time.Second || elapsed > 15*time.Second {
		t.Fatalf("returned after %v with the caller's context %v; want the client's ten-second bound", elapsed, ctx.Err())
	}
}
