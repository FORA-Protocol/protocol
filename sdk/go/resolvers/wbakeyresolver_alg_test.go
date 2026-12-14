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

// jwkAlgsNotRead holds alg values that are none of jwkAlgCases, so a key-directory JWK
// that carries one is skipped. The last one spells EdDSA with U+017F, the long s, which
// Unicode case folding takes for an s and lowercasing does not.
var jwkAlgsNotRead = []string{"RS256", "ES256", "EdD\u017fA"}

// TestJWKAlg_EveryKeyReaderReadsOnlyAKeyWhoseAlgNamesEd25519: every face that reads
// a directory's keys reads a key whose alg names Ed25519 and skips one whose alg
// names another algorithm, as it skips a key of another kty or crv. The directory
// lists the key under test first and an EdDSA key after it, so a skipped key leaves
// the second to be selected.
func TestJWKAlg_EveryKeyReaderReadsOnlyAKeyWhoseAlgNamesEd25519(t *testing.T) {
	t.Parallel()
	algs := slices.Clone(jwkAlgsNotRead)
	for _, c := range jwkAlgCases {
		algs = append(algs, c.alg)
	}
	for _, alg := range algs {
		read := !slices.Contains(jwkAlgsNotRead, alg)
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
