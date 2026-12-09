package resolvers_test

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// The tests of this file serve on port 443, so none calls t.Parallel.

// TestEntitlementKeyResolver_resolves: a key the issuer's directory lists, with kid its
// thumbprint, comes back with its window; the directory and its list are read from the
// issuer's origin, and a kid the directory does not list is unknown.
func TestEntitlementKeyResolver_resolves(t *testing.T) {
	o, priv, jwk := servedIssuer(t, "issuer-k1")
	r := entitlementResolver(o, func() time.Time { return wbaAnchor }, nil)
	k, err := r.Key(t.Context(), mustHost(t, o.Host), jwk.GetKid())
	if err != nil {
		t.Fatalf("Key: %v", err)
	}
	if !bytes.Equal(k.Public, priv.Public().(ed25519.PublicKey)) || !k.NotAfter.Equal(wbaAnchor.Add(time.Hour)) ||
		!k.NotBefore.Equal(wbaAnchor.Add(-time.Hour)) {
		t.Fatalf("key %+v, want the listed key with its window", k)
	}
	if !strings.Contains(strings.Join(o.Paths(), " "), wbaRevocationPath) {
		t.Fatal("the revocation list was never read")
	}
	// The directory decodes as the generated message, so revocation_url may also be
	// spelled with its JSON name.
	doc := marshalEntitlementDirectory(o.revocationURL(), jwk)
	o.setKeysDoc(bytes.Replace(doc, []byte(`"revocation_url"`), []byte(`"revocationUrl"`), 1))
	if _, err := entitlementResolver(o, func() time.Time { return wbaAnchor }, nil).
		Key(t.Context(), mustHost(t, o.Host), jwk.GetKid()); err != nil {
		t.Fatalf("a revocationUrl member: %v", err)
	}
	// The window is the caller's to judge, at its own clock: a resolver whose clock is
	// past the key's not_after still returns the key with its window.
	late := entitlementResolver(o, func() time.Time { return wbaAnchor.Add(2 * time.Hour) }, nil)
	if k, err := late.Key(t.Context(), mustHost(t, o.Host), jwk.GetKid()); err != nil ||
		!k.NotAfter.Equal(wbaAnchor.Add(time.Hour)) {
		t.Fatalf("Key at a clock past not_after = %+v, %v; want the key with its window", k, err)
	}
	other, _ := entitlementKey(t, "issuer-unlisted", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
	_, err = r.Key(t.Context(), mustHost(t, o.Host), mustThumbprint(t, other.Public().(ed25519.PublicKey)))
	if !errors.Is(err, helpers.ErrUnknownKey) {
		t.Fatalf("an unlisted kid: err = %v, want ErrUnknownKey", err)
	}
}

// TestEntitlementKeyResolver_discoveryFailures: each failure is a discovery failure for
// that issuer only, never an unknown key: another media type, no revocation_url (or
// one under a name the generated message does not have), a revocation_url off the
// origin, a list that cannot be read, a status other than 200, and a redirect.
func TestEntitlementKeyResolver_discoveryFailures(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(o *issuerOrigin, jwk *forav1.JsonWebKey)
		want error
	}{
		{"served as application/json", func(o *issuerOrigin, _ *forav1.JsonWebKey) {
			o.setMediaType("application/json")
		}, resolvers.ErrMediaTypeRefused},
		{"no revocation_url", func(o *issuerOrigin, jwk *forav1.JsonWebKey) {
			o.setKeysDoc(marshalEntitlementDirectory("", jwk))
		}, resolvers.ErrDirectoryUnavailable},
		{"a revocation_url under a name protojson does not read", func(o *issuerOrigin, jwk *forav1.JsonWebKey) {
			doc := marshalEntitlementDirectory(o.revocationURL(), jwk)
			o.setKeysDoc(bytes.Replace(doc, []byte(`"revocation_url"`), []byte(`"Revocation_URL"`), 1))
		}, resolvers.ErrDirectoryUnavailable},
		{"a revocation_url on another host", func(o *issuerOrigin, jwk *forav1.JsonWebKey) {
			o.setKeysDoc(marshalEntitlementDirectory("https://exchange.fora.test"+wbaRevocationPath, jwk))
		}, resolvers.ErrRevocationUnevaluated},
		{"a list that cannot be read", func(o *issuerOrigin, _ *forav1.JsonWebKey) {
			o.revDoc.Store(nil)
		}, resolvers.ErrRevocationUnevaluated},
		{"status 404", func(o *issuerOrigin, _ *forav1.JsonWebKey) { o.keysDoc.Store(nil) }, resolvers.ErrDocumentNotFound},
		{"a redirect", func(o *issuerOrigin, _ *forav1.JsonWebKey) {
			o.Handle(resolvers.EntitlementKeyDirectoryPath, http.RedirectHandler(o.URL+"/elsewhere", http.StatusFound))
		}, resolvers.ErrRedirectRefused},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, _, jwk := servedIssuer(t, "issuer-k1")
			r := entitlementResolver(o, func() time.Time { return wbaAnchor }, nil)
			if _, err := r.Key(t.Context(), mustHost(t, o.Host), jwk.GetKid()); err != nil {
				t.Fatalf("precondition: the unedited issuer: %v", err)
			}
			c.edit(o, jwk)
			_, err := entitlementResolver(o, func() time.Time { return wbaAnchor }, nil).
				Key(t.Context(), mustHost(t, o.Host), jwk.GetKid())
			if !errors.Is(err, c.want) || errors.Is(err, helpers.ErrUnknownKey) {
				t.Fatalf("err = %v, want %v and no unknown key", err, c.want)
			}
		})
	}
}

// TestEntitlementKeyResolver_invalidKeys: a directory key with no kid, a kid that is not
// its thumbprint, a private member, or no not_after is never valid, and the resolver
// logs it at error level; the valid key beside it still resolves.
func TestEntitlementKeyResolver_invalidKeys(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(jwk *forav1.JsonWebKey) []byte
		why  string
	}{
		{"no kid", func(jwk *forav1.JsonWebKey) []byte { jwk.Kid = nil; return harness.ProtoJSON(jwk) }, "no kid"},
		{"a kid of another key", func(jwk *forav1.JsonWebKey) []byte {
			kid := "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
			jwk.Kid = &kid
			return harness.ProtoJSON(jwk)
		}, "not its thumbprint"},
		{"a private member", func(jwk *forav1.JsonWebKey) []byte {
			b := harness.ProtoJSON(jwk)
			return append(b[:len(b)-1], []byte(`,"d":"AAAA"}`)...)
		}, "private member d"},
		{
			"no not_after", func(jwk *forav1.JsonWebKey) []byte { jwk.NotAfter = ""; return harness.ProtoJSON(jwk) },
			"not_after",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := newIssuerOrigin(t)
			_, bad := entitlementKey(t, "issuer-bad", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
			_, good := entitlementKey(t, "issuer-good", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
			badKid := bad.GetKid()
			o.setKeysDoc([]byte(`{"keys":[` + string(c.edit(bad)) + `,` + string(harness.ProtoJSON(good)) +
				`],"revocation_url":"` + o.revocationURL() + `"}`))
			o.setRevocation(marshalRevocation(wbaAnchor))
			logs := &slogBuffer{}
			r := entitlementResolver(o, func() time.Time { return wbaAnchor }, logs)
			if _, err := r.Key(t.Context(), mustHost(t, o.Host), good.GetKid()); err != nil {
				t.Fatalf("the valid key beside it: %v", err)
			}
			if _, err := r.Key(t.Context(), mustHost(t, o.Host), badKid); !errors.Is(err, helpers.ErrUnknownKey) {
				t.Fatalf("the invalid key: err = %v, want ErrUnknownKey", err)
			}
			if got := logs.String(); !strings.Contains(got, "level=ERROR") || !strings.Contains(got, c.why) {
				t.Fatalf("log = %q, want an error naming %q", got, c.why)
			}
		})
	}
}

// TestEntitlementKeyResolver_revokedKey: a key its issuer's list names is revoked, with
// the sentinel a helpers.KeySource reports.
func TestEntitlementKeyResolver_revokedKey(t *testing.T) {
	o := newIssuerOrigin(t)
	_, jwk := entitlementKey(t, "issuer-k1", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
	o.setKeys(jwk)
	o.setRevocation(marshalRevocation(wbaAnchor, jwk.GetKid()))
	_, err := entitlementResolver(o, func() time.Time { return wbaAnchor }, nil).
		Key(t.Context(), mustHost(t, o.Host), jwk.GetKid())
	if !errors.Is(err, helpers.ErrKeyRevoked) {
		t.Fatalf("err = %v, want helpers.ErrKeyRevoked", err)
	}
}

// TestEntitlementKeyResolver_cache: the directory is kept for one hour; an unknown kid
// refetches it once, and within 5 seconds of that refetch an unknown kid refetches
// nothing; after the hour the directory is read again, and a key it no longer lists
// stops counting.
func TestEntitlementKeyResolver_cache(t *testing.T) {
	o := newIssuerOrigin(t)
	_, k1 := entitlementKey(t, "issuer-k1", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(48*time.Hour))
	_, k2 := entitlementKey(t, "issuer-k2", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(48*time.Hour))
	o.setKeys(k1)
	o.setRevocation(marshalRevocation(wbaAnchor))
	clk := harness.NewClock(t, wbaAnchor)
	r := entitlementResolver(o, clk.Now, nil)
	iss := mustHost(t, o.Host)
	steps := []struct {
		name    string
		advance time.Duration
		kid     string
		ok      bool
		fetches int32
	}{
		{"the first read", 0, k1.GetKid(), true, 1},
		{"a known kid inside the hour", 30 * time.Minute, k1.GetKid(), true, 1},
		{"an unknown kid refetches once", 0, k2.GetKid(), false, 2},
		{"another unknown kid within 5 seconds", 4 * time.Second, k2.GetKid(), false, 2},
	}
	for _, s := range steps {
		clk.Advance(s.advance)
		_, err := r.Key(t.Context(), iss, s.kid)
		if (err == nil) != s.ok || o.keyFetches.Load() != s.fetches {
			t.Fatalf("%s: err %v, %d fetches; want ok %v, %d fetches", s.name, err, o.keyFetches.Load(), s.ok, s.fetches)
		}
	}
	o.setKeys(k2)
	clk.Advance(time.Hour)
	if _, err := r.Key(t.Context(), iss, k1.GetKid()); !errors.Is(err, helpers.ErrUnknownKey) {
		t.Fatalf("a removed key after the copy expired: err = %v, want ErrUnknownKey", err)
	}
	if _, err := r.Key(t.Context(), iss, k2.GetKid()); err != nil {
		t.Fatalf("the key the new copy lists: %v", err)
	}
}

// TestEntitlementKeyResolver_bodyLimit: a directory over the configured limit is a
// discovery failure; the protocol sets no limit, the verifier does.
func TestEntitlementKeyResolver_bodyLimit(t *testing.T) {
	o, _, jwk := servedIssuer(t, "issuer-k1")
	small := resolvers.NewEntitlementKeyResolver(resolvers.EntitlementKeyResolverOptions{
		WBAKeyResolverOptions: resolvers.WBAKeyResolverOptions{RootCAs: o.Trust, Now: func() time.Time { return wbaAnchor }},
		MaxDirectoryBytes:     64,
	})
	_, err := small.Key(t.Context(), mustHost(t, o.Host), jwk.GetKid())
	if !errors.Is(err, resolvers.ErrDirectoryUnavailable) || errors.Is(err, helpers.ErrUnknownKey) {
		t.Fatalf("err = %v, want ErrDirectoryUnavailable", err)
	}
}

// TestEntitlementKeyResolver_prefetch: Prefetch reads a publisher's and a contributor's
// directories, so the next Key makes no fetch; a host that cannot be read is reported.
func TestEntitlementKeyResolver_prefetch(t *testing.T) {
	publisher, _, _ := servedIssuer(t, "publisher-k1")
	contributor, _, ck := servedIssuer(t, "contributor-k1", harness.Named("exchange-a"))
	r := entitlementResolver(publisher, func() time.Time { return wbaAnchor }, nil)
	down := mustHost(t, newIssuerOrigin(t, harness.Named("exchange-b")).Host)
	err := r.Prefetch(t.Context(), mustHost(t, publisher.Host), mustHost(t, contributor.Host), down)
	if err == nil || !strings.Contains(err.Error(), down.String()) {
		t.Fatalf("Prefetch err = %v, want the unreadable host reported", err)
	}
	if publisher.keyFetches.Load() != 1 || contributor.keyFetches.Load() != 1 {
		t.Fatalf("prefetch fetches: %d, %d; want one each", publisher.keyFetches.Load(), contributor.keyFetches.Load())
	}
	if _, err := r.Key(t.Context(), mustHost(t, contributor.Host), ck.GetKid()); err != nil {
		t.Fatalf("Key after prefetch: %v", err)
	}
	if contributor.keyFetches.Load() != 1 {
		t.Fatalf("Key after prefetch fetched again: %d fetches", contributor.keyFetches.Load())
	}
}

// TestWBAKeyResolverKey: the WBA resolver is a helpers.KeySource for agent and Broker
// keys, by host, under the same rules as Resolve.
func TestWBAKeyResolverKey(t *testing.T) {
	t.Parallel()
	fx := newWBAFixture(t, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
	host, err := helpers.ParseHost(fx.origin.Host)
	if err != nil {
		t.Fatal(err)
	}
	r := wbaResolver(fx.origin.Trust)
	k, err := r.Key(t.Context(), host, fx.tp)
	if err != nil || !bytes.Equal(k.Public, fx.priv.Public().(ed25519.PublicKey)) {
		t.Fatalf("Key = %x, %v; want the listed key", k.Public, err)
	}
	_, err = r.Key(t.Context(), helpers.Host{}, fx.tp)
	if !errors.Is(err, helpers.ErrUnknownKey) {
		t.Fatalf("the zero host: err = %v, want ErrUnknownKey", err)
	}
	// A key whose directory states no window has none for the caller to judge.
	fx.jwk.NotAfter = ""
	fx.origin.setWBA(marshalWBA(fx.jwk))
	_, err = wbaResolver(fx.origin.Trust).Key(t.Context(), host, fx.tp)
	if !errors.Is(err, helpers.ErrKeyOutsideWindow) {
		t.Fatalf("a key with no not_after: err = %v, want ErrKeyOutsideWindow", err)
	}
}
