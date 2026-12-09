package resolvers_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// The tests of this file serve on port 443, so none calls t.Parallel.

// TestEntitlementKeyResolver_resolves: a key the issuer's directory lists, with kid its
// thumbprint, comes back with its window; the directory and its list are read from the
// issuer's origin, and a kid the directory does not list is unknown.
func TestEntitlementKeyResolver_resolves(t *testing.T) {
	o, priv, jwk := servedIssuer(t, "issuer-k1")
	r := entitlementResolver(o, func() time.Time { return wbaAnchor }, nil)
	k, err := r.Key(t.Context(), stack.Host(t, o.Host), jwk.GetKid())
	if err != nil {
		t.Fatalf("Key: %v", err)
	}
	if !bytes.Equal(k.Public, priv.Public().(ed25519.PublicKey)) || !k.NotAfter.Equal(wbaAnchor.Add(time.Hour)) ||
		!k.NotBefore.Equal(wbaAnchor.Add(-time.Hour)) {
		t.Fatalf("key %+v, want the listed key with its window", k)
	}
	if o.RevocationHits() == 0 {
		t.Fatal("the revocation list was never read")
	}
	// The directory decodes as the generated message, so revocation_url may also be
	// spelled with its JSON name.
	doc := harness.ProtoJSON(stack.EntitlementKeyDirectory(o.RevocationURL(), jwk))
	o.EntitlementKeys(bytes.Replace(doc, []byte(`"revocation_url"`), []byte(`"revocationUrl"`), 1))
	if _, err := entitlementResolver(o, func() time.Time { return wbaAnchor }, nil).
		Key(t.Context(), stack.Host(t, o.Host), jwk.GetKid()); err != nil {
		t.Fatalf("a revocationUrl member: %v", err)
	}
	// The window is the caller's to judge, at its own clock: a resolver whose clock is
	// past the key's not_after still returns the key with its window.
	late := entitlementResolver(o, func() time.Time { return wbaAnchor.Add(2 * time.Hour) }, nil)
	if k, err := late.Key(t.Context(), stack.Host(t, o.Host), jwk.GetKid()); err != nil ||
		!k.NotAfter.Equal(wbaAnchor.Add(time.Hour)) {
		t.Fatalf("Key at a clock past not_after = %+v, %v; want the key with its window", k, err)
	}
	_, err = r.Key(t.Context(), stack.Host(t, o.Host), stack.Thumbprint(t, harness.Key(t, "issuer-unlisted")))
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
		edit func(o *stack.Origin, jwk *forav1.JsonWebKey)
		want error
	}{
		{"served as application/json", func(o *stack.Origin, jwk *forav1.JsonWebKey) {
			doc := stack.EntitlementKeyDirectory(o.RevocationURL(), jwk)
			o.EntitlementKeys(harness.Bytes(harness.ProtoJSON(doc)).WithHeader("Content-Type", "application/json"))
		}, resolvers.ErrMediaTypeRefused},
		{"no revocation_url", func(o *stack.Origin, jwk *forav1.JsonWebKey) {
			o.EntitlementKeys(stack.EntitlementKeyDirectory("", jwk))
		}, resolvers.ErrDirectoryUnavailable},
		{"a revocation_url under a name protojson does not read", func(o *stack.Origin, jwk *forav1.JsonWebKey) {
			doc := harness.ProtoJSON(stack.EntitlementKeyDirectory(o.RevocationURL(), jwk))
			o.EntitlementKeys(bytes.Replace(doc, []byte(`"revocation_url"`), []byte(`"Revocation_URL"`), 1))
		}, resolvers.ErrDirectoryUnavailable},
		{"a revocation_url on another host", func(o *stack.Origin, jwk *forav1.JsonWebKey) {
			o.EntitlementKeys(stack.EntitlementKeyDirectory("https://exchange.fora.test"+stack.RevocationPath, jwk))
		}, resolvers.ErrRevocationUnevaluated},
		{"a list that cannot be read", func(o *stack.Origin, _ *forav1.JsonWebKey) {
			o.Revocations(harness.Bytes(nil).WithStatus(http.StatusNotFound))
		}, resolvers.ErrRevocationUnevaluated},
		{"status 404", func(o *stack.Origin, _ *forav1.JsonWebKey) {
			o.EntitlementKeys(harness.Bytes(nil).WithStatus(http.StatusNotFound))
		}, resolvers.ErrDocumentNotFound},
		{"a redirect", func(o *stack.Origin, _ *forav1.JsonWebKey) {
			o.EntitlementKeys(harness.Redirect(o.URL + "/elsewhere"))
		}, resolvers.ErrRedirectRefused},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, _, jwk := servedIssuer(t, "issuer-k1")
			r := entitlementResolver(o, func() time.Time { return wbaAnchor }, nil)
			if _, err := r.Key(t.Context(), stack.Host(t, o.Host), jwk.GetKid()); err != nil {
				t.Fatalf("precondition: the unedited issuer: %v", err)
			}
			c.edit(o, jwk)
			_, err := entitlementResolver(o, func() time.Time { return wbaAnchor }, nil).
				Key(t.Context(), stack.Host(t, o.Host), jwk.GetKid())
			if !errors.Is(err, c.want) || errors.Is(err, helpers.ErrUnknownKey) {
				t.Fatalf("err = %v, want %v and no unknown key", err, c.want)
			}
		})
	}
}

// TestEntitlementKeyResolver_invalidKeys: a directory key with no kid, a kid that is not
// its thumbprint, a private member, no not_after, or an x that encodes a point of low
// order is never valid, and the resolver logs it at error level with its reason; the
// valid key beside it still resolves.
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
		{"a point of low order", func(jwk *forav1.JsonWebKey) []byte {
			identity := make([]byte, ed25519.PublicKeySize)
			identity[0] = 1 // the identity point, y = 1
			jwk.X = base64.RawURLEncoding.EncodeToString(identity)
			return harness.ProtoJSON(jwk)
		}, "low_order_key"},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := newIssuerOrigin(t)
			_, bad := issuerKey(t, "issuer-bad")
			_, good := issuerKey(t, "issuer-good")
			badKid := bad.GetKid()
			o.EntitlementKeys([]byte(`{"keys":[` + string(c.edit(bad)) + `,` + string(harness.ProtoJSON(good)) +
				`],"revocation_url":"` + o.RevocationURL() + `"}`))
			o.Revocations(stack.RevocationList(wbaAnchor))
			logs := &harness.Logs{}
			r := entitlementResolver(o, func() time.Time { return wbaAnchor }, logs)
			if _, err := r.Key(t.Context(), stack.Host(t, o.Host), good.GetKid()); err != nil {
				t.Fatalf("the valid key beside it: %v", err)
			}
			if _, err := r.Key(t.Context(), stack.Host(t, o.Host), badKid); !errors.Is(err, helpers.ErrUnknownKey) {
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
	_, jwk := issuerKey(t, "issuer-k1")
	o.ListEntitlementKeys(jwk)
	o.Revocations(stack.RevocationList(wbaAnchor, jwk.GetKid()))
	_, err := entitlementResolver(o, func() time.Time { return wbaAnchor }, nil).
		Key(t.Context(), stack.Host(t, o.Host), jwk.GetKid())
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
	window := func(name string) *forav1.JsonWebKey {
		return stack.EntitlementKey(t, harness.Key(t, name), wbaAnchor.Add(-time.Hour), wbaAnchor.Add(48*time.Hour))
	}
	k1, k2 := window("issuer-k1"), window("issuer-k2")
	o.ListEntitlementKeys(k1)
	o.Revocations(stack.RevocationList(wbaAnchor))
	clk := harness.NewClock(t, wbaAnchor)
	r := entitlementResolver(o, clk.Now, nil)
	iss := stack.Host(t, o.Host)
	steps := []struct {
		name    string
		advance time.Duration
		kid     string
		ok      bool
		fetches int64
	}{
		{"the first read", 0, k1.GetKid(), true, 1},
		{"a known kid inside the hour", 30 * time.Minute, k1.GetKid(), true, 1},
		{"an unknown kid refetches once", 0, k2.GetKid(), false, 2},
		{"another unknown kid within 5 seconds", 4 * time.Second, k2.GetKid(), false, 2},
	}
	for _, s := range steps {
		clk.Advance(s.advance)
		_, err := r.Key(t.Context(), iss, s.kid)
		if (err == nil) != s.ok || o.EntitlementKeyHits() != s.fetches {
			t.Fatalf("%s: err %v, %d fetches; want ok %v, %d fetches", s.name, err, o.EntitlementKeyHits(), s.ok, s.fetches)
		}
	}
	o.ListEntitlementKeys(k2)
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
	_, err := small.Key(t.Context(), stack.Host(t, o.Host), jwk.GetKid())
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
	down := stack.Host(t, newIssuerOrigin(t, harness.Named("exchange-b")).Host)
	err := r.Prefetch(t.Context(), stack.Host(t, publisher.Host), stack.Host(t, contributor.Host), down)
	if err == nil || !strings.Contains(err.Error(), down.String()) {
		t.Fatalf("Prefetch err = %v, want the unreadable host reported", err)
	}
	if publisher.EntitlementKeyHits() != 1 || contributor.EntitlementKeyHits() != 1 {
		t.Fatalf("prefetch fetches: %d, %d; want one each", publisher.EntitlementKeyHits(), contributor.EntitlementKeyHits())
	}
	if _, err := r.Key(t.Context(), stack.Host(t, contributor.Host), ck.GetKid()); err != nil {
		t.Fatalf("Key after prefetch: %v", err)
	}
	if contributor.EntitlementKeyHits() != 1 {
		t.Fatalf("Key after prefetch fetched again: %d fetches", contributor.EntitlementKeyHits())
	}
}

// TestWBAKeyResolverKey: the WBA resolver is a helpers.KeySource for agent and Broker
// keys, by host, under the same rules as Resolve.
func TestWBAKeyResolverKey(t *testing.T) {
	t.Parallel()
	fx := newWBAFixture(t, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
	host := stack.Host(t, fx.origin.Host)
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

// TestEntitlementKeyResolver_redactsARevocationURL: a revocation_url that carries
// userinfo is refused, and the warning the refusal logs names it without the userinfo.
func TestEntitlementKeyResolver_redactsARevocationURL(t *testing.T) {
	o, _, jwk := servedIssuer(t, "issuer-k1")
	o.EntitlementKeys(stack.EntitlementKeyDirectory("https://u:secret@"+o.Host+stack.RevocationPath, jwk))
	logs := &harness.Logs{}
	_, err := entitlementResolver(o, func() time.Time { return wbaAnchor }, logs).
		Key(t.Context(), stack.Host(t, o.Host), jwk.GetKid())
	if !errors.Is(err, resolvers.ErrRevocationUnevaluated) {
		t.Fatalf("err = %v, want ErrRevocationUnevaluated", err)
	}
	if got := logs.String(); !strings.Contains(got, "revocation_url") || strings.Contains(got, "secret") {
		t.Fatalf("log = %q, want the refusal with no userinfo", got)
	}
}
