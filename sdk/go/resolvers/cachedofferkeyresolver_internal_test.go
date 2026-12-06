package resolvers

// The per-domain offer-key cache, tested from inside the package.
//
// Eviction itself is pinned once on the shared bounded map this cache is built
// from. What is left here is the resolver's own layer: that it is bounded at all,
// and that a refresh of a known domain does not consume a second slot.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

// signedDirectories is the transport of a client a user supplies that answers every
// directory read with a directory of one window-active key, signed for the authority
// the request names, so a Resolve reaches the cache write.
type signedDirectories struct {
	key  harness.KeyPair
	body []byte
}

func (d signedDirectories) RoundTrip(req *http.Request) (*http.Response, error) {
	thumbprint, err := helpers.Thumbprint(d.key.Public)
	if err != nil {
		return nil, err
	}
	signer, err := helpers.NewEd25519Signer(thumbprint, d.key.Private)
	if err != nil {
		return nil, err
	}
	sig, err := helpers.SignDirectoryResponse(req.Context(), req.Host, d.body, []helpers.Signer{signer},
		helpers.DirectoryResponseWindow{Created: 1, Expires: 1 << 40})
	if err != nil {
		return nil, err
	}
	rec := httptest.NewRecorder()
	sig.Apply(rec.Header())
	rec.Header().Set("Content-Type", WBADirectoryMediaType)
	_, _ = rec.Write(d.body)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

// oneKeyDirectory returns a client that answers every domain with a directory carrying
// one window-active key.
func oneKeyDirectory(t *testing.T, now time.Time) *http.Client {
	t.Helper()
	key := harness.Key(t, "offer-key-cache")
	dir := &forav1.WBAFile{Keys: []*forav1.JsonWebKey{harness.JWK(key.Public, now.Add(-time.Hour), now.Add(time.Hour))}}
	body, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(dir)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Transport: signedDirectories{key: key, body: body}}
}

func TestOfferKeyCache_IsBoundedAtTheCap(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	r := NewCachedOfferKeyResolver(CachedOfferKeyResolverConfig{
		HTTP: oneKeyDirectory(t, now),
		TTL:  time.Hour,
		Now:  func() time.Time { return now },
	})
	for i := range maxCachedOfferKeys + 10 {
		if _, err := r.Resolve(context.Background(), fmt.Sprintf("ex%d.test", i)); err != nil {
			t.Fatalf("resolve %d: %v", i, err)
		}
	}
	// EXACTLY the cap, not merely at-or-under it: this is what pins that the
	// resolver passed its own constant to the shared cache rather than some other
	// bound. Ordering is pinned once, on the shared type.
	if got := r.cache.Len(); got != maxCachedOfferKeys {
		t.Errorf("cache size = %d, want exactly %d", got, maxCachedOfferKeys)
	}
}

// Re-resolving a known domain after its TTL lapses refreshes it in place rather
// than consuming a second slot — otherwise every refresh would evict an unrelated
// exchange.
func TestOfferKeyCache_RefreshingAKnownDomainKeepsOneSlot(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	r := NewCachedOfferKeyResolver(CachedOfferKeyResolverConfig{
		HTTP: oneKeyDirectory(t, now),
		TTL:  time.Minute,
		Now:  func() time.Time { return now },
	})
	if _, err := r.Resolve(context.Background(), "ex.test"); err != nil {
		t.Fatalf("first resolve: %v", err)
	}
	now = now.Add(2 * time.Minute) // expire the entry, forcing the write path again
	if _, err := r.Resolve(context.Background(), "ex.test"); err != nil {
		t.Fatalf("second resolve: %v", err)
	}
	if got := r.cache.Len(); got != 1 {
		t.Errorf("cache size = %d, want 1", got)
	}
}
