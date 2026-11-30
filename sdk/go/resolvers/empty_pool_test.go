package resolvers_test

// A RootCAs pool that holds no certificate names no root, so a leg built with one
// refuses every request with an error that names the empty pool, before any dial.
// The constructors return no error, so the refusal is what each face's first call
// returns. One face per place this package builds a leg from a pool: the JWKS
// default client; the guarded client, through NewGuardedClientWithRootCAs (the
// document readers, the endpoint resolver and the requirements reader build the same
// client); the WBA directory client; and the content fetcher. The host is reserved and never resolves, so a leg that
// dialled would fail for another reason.

import (
	"crypto/x509"
	"errors"
	"net/http"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/trust"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

func TestEveryLegRefusesAnEmptyRootCAsPool(t *testing.T) {
	t.Parallel()
	const origin = "https://peer.test"
	for name, call := range map[string]func(t *testing.T, empty *x509.CertPool) error{
		"WellKnownKeyResolver": func(t *testing.T, empty *x509.CertPool) error {
			_, err := resolvers.NewWellKnownKeyResolver(origin+"/jwks.json", resolvers.WellKnownOptions{RootCAs: empty}).
				Resolve(t.Context(), "kid")
			return err
		},
		"NewGuardedClientWithRootCAs": func(t *testing.T, empty *x509.CertPool) error {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, origin+"/guarded", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := resolvers.NewGuardedClientWithRootCAs(empty).Do(req)
			if err == nil {
				_ = resp.Body.Close()
			}
			return err
		},
		"WBAKeyResolver": func(t *testing.T, empty *x509.CertPool) error {
			_, err := resolvers.NewWBAKeyResolver(resolvers.WBAKeyResolverOptions{RootCAs: empty}).
				Resolve(helpers.WithSignatureAgent(t.Context(), origin), "kid")
			return err
		},
		"ContentFetcher": func(t *testing.T, empty *x509.CertPool) error {
			_, err := resolvers.NewContentFetcher(resolvers.ContentFetchOptions{RootCAs: empty}).
				Fetch(t.Context(), origin+"/content", newPopSigner(t))
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := call(t, x509.NewCertPool()); !errors.Is(err, trust.ErrEmptyPool) {
				t.Fatalf("err = %v, want the empty pool refused (%v)", err, trust.ErrEmptyPool)
			}
		})
	}
}
