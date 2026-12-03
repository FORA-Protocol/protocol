package resolvers_test

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

func jwksHandler(keys map[string]ed25519.PublicKey, hits *int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits != nil {
			*hits++
		}
		// RFC 7517 member names are lowercase (kty/crv/x/kid). The json tags are
		// required: go-jose parses JWK members case-sensitively, so a tag-less
		// struct (capitalized "Kty"/"Crv"/"X") produces a non-RFC document that a
		// spec-conformant parser rejects. The prior hand-rolled decoder accepted it
		// via Go's case-insensitive struct-tag matching — a leniency bug, not a
		// contract; a real well-known endpoint emits lowercase members.
		type jwk struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			X   string `json:"x"`
		}
		doc := struct {
			Keys []jwk `json:"keys"`
		}{}
		for kid, pub := range keys {
			doc.Keys = append(doc.Keys, jwk{kid, "OKP", "Ed25519", base64.RawURLEncoding.EncodeToString(pub)})
		}
		_ = json.NewEncoder(w).Encode(doc)
	})
}

func TestWellKnownKeyResolver_fetchCacheMiss(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(nil)
	hits := 0
	srv := httptest.NewServer(jwksHandler(map[string]ed25519.PublicKey{"ex.v1": pub}, &hits))
	defer srv.Close()

	r := resolvers.NewWellKnownKeyResolver(srv.URL, resolvers.WellKnownOptions{TTL: time.Hour})
	got, err := r.Resolve(context.Background(), "ex.v1")
	if err != nil || !got.Equal(pub) {
		t.Fatalf("resolve: %v", err)
	}
	// Second resolve is cached — no extra fetch.
	if _, err := r.Resolve(context.Background(), "ex.v1"); err != nil {
		t.Fatal(err)
	}
	if hits != 1 {
		t.Errorf("fetch hits = %d, want 1 (cached)", hits)
	}
	// Unknown kid (within cache) does not refetch and is unknown.
	if _, err := r.Resolve(context.Background(), "nope"); !errors.Is(err, helpers.ErrUnknownKey) {
		t.Errorf("unknown kid err = %v", err)
	}
}

func TestWellKnownKeyResolver_ttlRefresh(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(nil)
	hits := 0
	srv := httptest.NewServer(jwksHandler(map[string]ed25519.PublicKey{"ex.v1": pub}, &hits))
	defer srv.Close()

	now := time.Unix(1700000000, 0)
	r := resolvers.NewWellKnownKeyResolver(srv.URL, resolvers.WellKnownOptions{
		TTL: time.Minute,
		Now: func() time.Time { return now },
	})
	if _, err := r.Resolve(context.Background(), "ex.v1"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute) // expire the cache
	if _, err := r.Resolve(context.Background(), "ex.v1"); err != nil {
		t.Fatal(err)
	}
	if hits != 2 {
		t.Errorf("fetch hits = %d, want 2 (TTL expired → refetch)", hits)
	}
}

func TestWellKnownKeyResolver_allowlist(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(nil)
	srv := httptest.NewServer(jwksHandler(map[string]ed25519.PublicKey{"ex.v1": pub}, nil))
	defer srv.Close()
	r := resolvers.NewWellKnownKeyResolver(srv.URL, resolvers.WellKnownOptions{
		Allow: func(k string) bool { return k == "allowed" },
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
	pub, _, _ := ed25519.GenerateKey(nil)
	x := base64.RawURLEncoding.EncodeToString(pub)
	for _, tc := range []struct{ name, verMember string }{
		{"no ver", ""},
		{"unrecognised major", `"ver":"2.0",`},
		{"non-string ver", `"ver":1,`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = fmt.Fprintf(
					w,
					`{%s"keys":[{"kid":"ex.v1","kty":"OKP","crv":"Ed25519","x":%q}]}`,
					tc.verMember,
					x,
				)
			}))
			defer srv.Close()
			r := resolvers.NewWellKnownKeyResolver(srv.URL, resolvers.WellKnownOptions{TTL: time.Hour})
			got, err := r.Resolve(context.Background(), "ex.v1")
			if err != nil || !got.Equal(pub) {
				t.Fatalf("resolve = %v, %v; a key document is not gated on a manifest version", got, err)
			}
		})
	}
}

// The resolver's default client follows the redirect cap the SDK's other default
// clients apply: a chain of five redirects reaches the key set, and a chain of six
// is refused for its length, with redirect_refused.
func TestWellKnownKeyResolver_defaultCapsRedirects(t *testing.T) {
	t.Parallel()
	pub, _, _ := ed25519.GenerateKey(nil)
	keys := jwksHandler(map[string]ed25519.PublicKey{"ex.v1": pub}, nil)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// /n redirects to /(n-1); /0 serves the key set.
		n, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
		if n <= 0 {
			keys.ServeHTTP(w, r)
			return
		}
		http.Redirect(w, r, srv.URL+"/"+strconv.Itoa(n-1), http.StatusFound)
	}))
	defer srv.Close()

	r := resolvers.NewWellKnownKeyResolver(srv.URL+"/5", resolvers.WellKnownOptions{})
	if got, err := r.Resolve(context.Background(), "ex.v1"); err != nil || !got.Equal(pub) {
		t.Fatalf("five redirects: resolve = %v, %v; want the key", got, err)
	}
	r = resolvers.NewWellKnownKeyResolver(srv.URL+"/6", resolvers.WellKnownOptions{})
	if _, err := r.Resolve(context.Background(), "ex.v1"); helpers.RefusalReason(err) != "redirect_refused" {
		t.Fatalf("six redirects: resolve err = %v, want the redirect_refused refusal", err)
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
			var mu sync.Mutex
			var paths []string
			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				paths = append(paths, r.URL.Path)
				mu.Unlock()
				if r.URL.Path == "/start" {
					w.Header().Set("Location", c.location(srv.URL))
					w.WriteHeader(http.StatusFound)
				}
			}))
			defer srv.Close()
			r := resolvers.NewWellKnownKeyResolver(srv.URL+"/start", resolvers.WellKnownOptions{})
			if _, err := r.Resolve(context.Background(), "ex.v1"); helpers.RefusalReason(err) != c.want {
				t.Fatalf("resolve err = %v, want the %s refusal", err, c.want)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(paths, []string{"/start"}) {
				t.Fatalf("the origin saw %v, want only the redirecting request", paths)
			}
		})
	}
}

// The resolver's default client refuses a redirect that steps down from https to
// plaintext http, with scheme_refused, before the plaintext target is dialed: an on-path
// party could answer for the origin there.
func TestWellKnownKeyResolver_defaultRefusesAStepDownToHTTP(t *testing.T) {
	t.Parallel()
	var plainHits atomic.Int64
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { plainHits.Add(1) }))
	defer plain.Close()
	origin := httptest.NewTLSServer(http.RedirectHandler(plain.URL+"/jwks.json", http.StatusFound))
	defer origin.Close()
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())

	r := resolvers.NewWellKnownKeyResolver(origin.URL+"/start", resolvers.WellKnownOptions{RootCAs: roots})
	if _, err := r.Resolve(context.Background(), "ex.v1"); helpers.RefusalReason(err) != "scheme_refused" {
		t.Fatalf("resolve err = %v, want the scheme_refused refusal", err)
	}
	if n := plainHits.Load(); n != 0 {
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
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	start := time.Now()
	_, err := resolvers.NewWellKnownKeyResolver(srv.URL, resolvers.WellKnownOptions{}).Resolve(ctx, "ex.v1")
	elapsed := time.Since(start)
	var timeout interface{ Timeout() bool }
	if !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("resolve err = %v, want the client's own timeout", err)
	}
	if ctx.Err() != nil || elapsed < 10*time.Second || elapsed > 15*time.Second {
		t.Fatalf("returned after %v with the caller's context %v; want the client's ten-second bound", elapsed, ctx.Err())
	}
}
