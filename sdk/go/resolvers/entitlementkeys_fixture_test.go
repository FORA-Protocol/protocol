package resolvers_test

// The issuer origin the entitlement key resolver tests serve: a wbaOrigin on port 443
// that also serves an entitlement key directory, with its media type and a fetch count.
// It sits in a file that declares no test (ADR-003 rule 5).

import (
	"bytes"
	"crypto/ed25519"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// issuerOrigin is an issuer's origin on port 443: its entitlement key directory at the
// fixed path, and its revocation list (wbaOrigin.setRevocation). keyFetches counts the
// directory fetches.
type issuerOrigin struct {
	*wbaOrigin
	keyFetches atomic.Int32
	keysDoc    atomic.Pointer[[]byte]
	mediaType  atomic.Pointer[string]
}

// newIssuerOrigin starts an issuer origin, publisher.fora.test unless opts name another.
// It serves on port 443, so the test that takes one does not call t.Parallel.
func newIssuerOrigin(t *testing.T, opts ...harness.Option) *issuerOrigin {
	t.Helper()
	all := append([]harness.Option{harness.Named("publisher")}, opts...)
	o := &issuerOrigin{wbaOrigin: newWBAOrigin(t, append(all, harness.OnPort443())...)}
	o.Handle(resolvers.EntitlementKeyDirectoryPath, http.HandlerFunc(o.serveKeys))
	return o
}

// setKeys serves the directory listing keys and naming the origin's own revocation list.
func (o *issuerOrigin) setKeys(keys ...*forav1.JsonWebKey) {
	o.setKeysDoc(marshalEntitlementDirectory(o.revocationURL(), keys...))
}

// setKeysDoc serves b as the directory.
func (o *issuerOrigin) setKeysDoc(b []byte) { o.keysDoc.Store(&b) }

// setMediaType serves the directory under mediaType in place of the profile's.
func (o *issuerOrigin) setMediaType(mediaType string) { o.mediaType.Store(&mediaType) }

func (o *issuerOrigin) serveKeys(w http.ResponseWriter, _ *http.Request) {
	o.keyFetches.Add(1)
	doc := o.keysDoc.Load()
	if doc == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	mediaType := resolvers.EntitlementKeyDirectoryMediaType
	if m := o.mediaType.Load(); m != nil {
		mediaType = *m
	}
	w.Header().Set("Content-Type", mediaType)
	_, _ = w.Write(*doc)
}

// marshalEntitlementDirectory is an entitlement key directory listing keys and naming
// revocationURL.
func marshalEntitlementDirectory(revocationURL string, keys ...*forav1.JsonWebKey) []byte {
	return harness.ProtoJSON(&forav1.EntitlementKeyDirectory{Keys: keys, RevocationUrl: revocationURL})
}

// entitlementKey is the key seed derives as an entitlement key directory lists it: kid
// its RFC 7638 thumbprint, valid over [notBefore, notAfter).
func entitlementKey(t *testing.T, seed string, notBefore, notAfter time.Time) (ed25519.PrivateKey, *forav1.JsonWebKey) {
	t.Helper()
	priv, jwk := newSigningKey(seed, notBefore, notAfter)
	kid := mustThumbprint(t, priv.Public().(ed25519.PublicKey))
	jwk.Kid = &kid
	return priv, jwk
}

// entitlementResolver is the resolver a test reads the issuer through, trusting the
// run's test CA, with its clock now and its diagnostics in logs.
func entitlementResolver(o *issuerOrigin, now func() time.Time, logs *slogBuffer) *resolvers.EntitlementKeyResolver {
	return resolvers.NewEntitlementKeyResolver(resolvers.EntitlementKeyResolverOptions{
		WBAKeyResolverOptions: resolvers.WBAKeyResolverOptions{RootCAs: o.Trust, Now: now, Logger: logs.logger()},
	})
}

// slogBuffer collects what a resolver logs, for the tests that it logs a refusal. A nil
// slogBuffer discards.
type slogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *slogBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *slogBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func (s *slogBuffer) logger() *slog.Logger {
	if s == nil {
		return slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return slog.New(slog.NewTextHandler(s, nil))
}

// mustHost parses a host of the peer network.
func mustHost(t *testing.T, s string) helpers.Host {
	t.Helper()
	h, err := helpers.ParseHost(s)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// servedIssuer starts an issuer origin (newIssuerOrigin) that lists one key, seeded by
// seed and valid an hour either side of wbaAnchor, and serves an empty revocation list.
func servedIssuer(
	t *testing.T,
	seed string,
	opts ...harness.Option,
) (*issuerOrigin, ed25519.PrivateKey, *forav1.JsonWebKey) {
	t.Helper()
	o := newIssuerOrigin(t, opts...)
	priv, jwk := entitlementKey(t, seed, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
	o.setKeys(jwk)
	o.setRevocation(marshalRevocation(wbaAnchor))
	return o, priv, jwk
}
