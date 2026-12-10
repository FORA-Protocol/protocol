package resolvers_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// The alg values a key-directory JWK reads as Ed25519: none, the JOSE names EdDSA
// (RFC 8037) and Ed25519 (RFC 9864), and ed25519, the HTTP Message Signatures name
// that directories written to WG-00 carry. Any other value names another algorithm,
// the JOSE names in another letter case included.
var (
	jwkAlgsRead    = []string{"EdDSA", "Ed25519", "ed25519", ""}
	jwkAlgsNotRead = []string{"RS256", "ES256", "EDDSA"}
)

// TestJWKAlg_EveryKeyReaderReadsOnlyAKeyWhoseAlgNamesEd25519: every face that reads
// a directory's keys reads a key whose alg names Ed25519 and skips one whose alg
// names another algorithm, as it skips a key of another kty or crv. The directory
// lists the key under test first and an EdDSA key after it, so a skipped key leaves
// the second to be selected.
func TestJWKAlg_EveryKeyReaderReadsOnlyAKeyWhoseAlgNamesEd25519(t *testing.T) {
	t.Parallel()
	for _, alg := range append(slices.Clone(jwkAlgsRead), jwkAlgsNotRead...) {
		read := slices.Contains(jwkAlgsRead, alg)
		name := alg
		if alg == "" {
			name = "absent"
		}
		priv, jwk := newSigningKey("jwk-alg-"+alg, wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
		jwk.Alg = alg
		otherPub, other := activeWindowJWK("jwk-alg-other-" + alg)
		dir := &forav1.WBAFile{Keys: []*forav1.JsonWebKey{jwk, other}}
		want := otherPub
		if read {
			want = priv.Public().(ed25519.PublicKey)
		}
		t.Run(name+"/selectors", func(t *testing.T) { requireEverySelectorPicks(t, dir, want) })
		t.Run(name+"/CachedOfferKeyResolver", func(t *testing.T) {
			t.Parallel()
			origin := newWBAOrigin(t)
			origin.setWBA(marshalWBA(jwk, other))
			r := resolvers.NewCachedOfferKeyResolver(resolvers.CachedOfferKeyResolverConfig{
				RootCAs: origin.Trust, Now: func() time.Time { return wbaAnchor },
			})
			got, err := r.Resolve(context.Background(), origin.Host)
			if err != nil || !got.Equal(want) {
				t.Fatalf("Resolve = %x, %v; want the key %x", got, err, want)
			}
		})
		t.Run(name+"/WBAKeyResolver", func(t *testing.T) {
			t.Parallel()
			requireResolvedByThumbprint(t, jwk, other, priv, read)
		})
	}
}

// requireEverySelectorPicks holds the four active-key faces to selecting want from dir.
func requireEverySelectorPicks(t *testing.T, dir *forav1.WBAFile, want ed25519.PublicKey) {
	t.Helper()
	never := func(string) bool { return false }
	for face, sel := range map[string]func() (ed25519.PublicKey, error){
		"ActiveEd25519Key": func() (ed25519.PublicKey, error) { return resolvers.ActiveEd25519Key(dir, wbaAnchor) },
		"ActiveEd25519KeyWithExpiry": func() (ed25519.PublicKey, error) {
			pub, _, err := resolvers.ActiveEd25519KeyWithExpiry(dir, wbaAnchor)
			return pub, err
		},
		"ActiveEd25519KeyScreened": func() (ed25519.PublicKey, error) {
			return resolvers.ActiveEd25519KeyScreened(dir, wbaAnchor, never)
		},
		"ActiveEd25519KeyWithExpiryScreened": func() (ed25519.PublicKey, error) {
			pub, _, err := resolvers.ActiveEd25519KeyWithExpiryScreened(dir, wbaAnchor, never)
			return pub, err
		},
	} {
		if got, err := sel(); err != nil || !got.Equal(want) {
			t.Errorf("%s = %x, %v; want the key %x", face, got, err, want)
		}
	}
}

// requireResolvedByThumbprint resolves the thumbprint of priv, listed as jwk beside
// other, through WBAKeyResolver: the key when read, otherwise ErrUnknownKey naming
// the alg it was skipped for.
func requireResolvedByThumbprint(
	t *testing.T, jwk, other *forav1.JsonWebKey, priv ed25519.PrivateKey, read bool,
) {
	t.Helper()
	origin := newWBAOrigin(t)
	origin.setWBA(marshalWBA(jwk, other))
	ctx := helpers.WithSignatureAgent(context.Background(), origin.url)
	got, err := wbaResolver(origin.Trust).Resolve(ctx, mustThumbprint(t, priv.Public().(ed25519.PublicKey)))
	if read {
		if err != nil || !got.Equal(priv.Public()) {
			t.Fatalf("Resolve = %x, %v; want the listed key", got, err)
		}
		return
	}
	if !errors.Is(err, helpers.ErrUnknownKey) || !strings.Contains(err.Error(), `alg "`+jwk.GetAlg()+`"`) {
		t.Fatalf("Resolve error = %v, want ErrUnknownKey naming alg %q", err, jwk.GetAlg())
	}
}
