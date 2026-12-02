//go:build peernet

package resolvers_test

// RootCAs on every leg this package builds a client for, against a peer whose leaf
// the run's test CA signed. These are the faces that build their own client or
// transport when the caller injects none, each given its RootCAs through its own
// options value:
//
//   - ReadOptions: ReadManifest, ReadWBADirectory, ReadRevocationList and
//     ReadLicenseDocument;
//   - WellKnownOptions: NewWellKnownKeyResolver, NewWellKnownEndpointResolver and
//     NewWellKnownRequirementsReader;
//   - WBAKeyResolverOptions: NewWBAKeyResolver;
//   - WBADirectoryFetcherOptions: NewWBADirectoryFetcher;
//   - ContentFetchOptions: NewContentFetcher, also over a BaseTransport whose own
//     root set trusts nothing, so RootCAs must replace that root set and keep the
//     base's other TLS settings (peernet.UntrustingBase);
//   - NewGuardedClientWithRootCAs: the guarded client;
//   - NewGuardedTransportWithRootCAs: the guarded transport, also over a
//     BaseTransport whose own root set trusts nothing (peernet.UntrustingBase);
//   - SSRFGuard, which takes no pool: a caller gives it roots in its base
//     transport's TLSClientConfig, which it keeps, so the leg's base carries them.
//
// Each leg is driven through its face by peernet.TrustLegs. With no RootCAs it
// trusts the system pool, so the TLS handshake fails against the test CA and the
// peer receives no request. With RootCAs holding the test CA it reaches the peer.
// The peer answers 404, so a face that reached it may still return an error; what is
// asserted is whether the request arrived. With RootCAs holding no certificate the
// face refuses with trust.ErrEmptyPool before any dial; the SSRFGuard leg, whose
// roots sit in its own base, is not driven that way.

import (
	"crypto/tls"
	"net"
	"net/http"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/peernet"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// leg is one face that builds its own client, and call one call of it.
type (
	leg  = peernet.Leg[*testing.T]
	call = peernet.Call[*testing.T]
)

func TestPeerEveryResolverLegTrustsOnlyItsRootCAs(t *testing.T) {
	peernet.TrustLegs(t, peernet.NotFound, append(readerLegs(), resolverLegs()...))
}

// readerLegs are the document readers, which share ReadOptions.
func readerLegs() []leg {
	return []leg{
		{Name: "ReadManifest", Path: helpers.WellKnownPath, Drive: func(c call) error {
			_, err := resolvers.ReadManifest(c.T.Context(), c.Peer.Host, resolvers.ReadOptions{RootCAs: c.Roots})
			return err
		}},
		{Name: "ReadWBADirectory", Path: resolvers.WBADirectoryPath, Drive: func(c call) error {
			_, err := resolvers.ReadWBADirectory(c.T.Context(), c.Peer.Host, resolvers.ReadOptions{RootCAs: c.Roots})
			return err
		}},
		{Name: "ReadRevocationList", Path: "/revocations", Drive: func(c call) error {
			opts := resolvers.ReadOptions{RootCAs: c.Roots}
			_, err := resolvers.ReadRevocationList(c.T.Context(), c.Peer.URL+"/revocations", opts)
			return err
		}},
		{Name: "ReadLicenseDocument", Path: "/license", Drive: func(c call) error {
			license := &forav1.License{
				Uri:       proto.String(c.Peer.URL + "/license"),
				UriDigest: proto.String("sha256:" + strings.Repeat("0", 64)),
			}
			_, err := resolvers.ReadLicenseDocument(c.T.Context(), license, resolvers.ReadOptions{RootCAs: c.Roots})
			return err
		}},
	}
}

// resolverLegs are the resolvers, the directory fetcher and the content fetcher.
func resolverLegs() []leg {
	return []leg{
		{Name: "WellKnownKeyResolver", Path: "/jwks.json", Drive: func(c call) error {
			_, err := resolvers.NewWellKnownKeyResolver(c.Peer.URL+"/jwks.json", resolvers.WellKnownOptions{RootCAs: c.Roots}).
				Resolve(c.T.Context(), "kid")
			return err
		}},
		{Name: "WellKnownEndpointResolver", Path: helpers.WellKnownPath, Drive: func(c call) error {
			_, err := resolvers.NewWellKnownEndpointResolver(resolvers.WellKnownOptions{RootCAs: c.Roots}).
				ResolveEndpoint(c.T.Context(), c.Peer.Host)
			return err
		}},
		{Name: "WellKnownRequirementsReader", Path: helpers.WellKnownPath, Drive: func(c call) error {
			_, err := resolvers.NewWellKnownRequirementsReader(resolvers.WellKnownOptions{RootCAs: c.Roots}).
				ResolveRegistrationRequirements(c.T.Context(), c.Peer.Host)
			return err
		}},
		{Name: "WBAKeyResolver", Path: resolvers.WBADirectoryPath, Drive: func(c call) error {
			_, err := resolvers.NewWBAKeyResolver(resolvers.WBAKeyResolverOptions{RootCAs: c.Roots}).
				Resolve(helpers.WithSignatureAgent(c.T.Context(), c.Peer.URL), "kid")
			return err
		}},
		{Name: "WBADirectoryFetcher", Path: resolvers.WBADirectoryPath, Drive: func(c call) error {
			host, port, err := net.SplitHostPort(c.Peer.Host)
			if err != nil {
				c.T.Fatal(err)
			}
			fetch := resolvers.NewWBADirectoryFetcher(nil, "https", port, resolvers.WBADirectoryFetcherOptions{RootCAs: c.Roots})
			_, err = fetch(c.T.Context(), host)
			return err
		}},
		{Name: "ContentFetcher", Path: "/content", Drive: func(c call) error {
			_, err := resolvers.NewContentFetcher(resolvers.ContentFetchOptions{RootCAs: c.Roots}).
				Fetch(c.T.Context(), c.Peer.URL+"/content", newPopSigner(c.T))
			return err
		}},
		{Name: "ContentFetcher over a base transport", Path: "/content", Drive: func(c call) error {
			opts := resolvers.ContentFetchOptions{BaseTransport: peernet.UntrustingBase(c), RootCAs: c.Roots}
			_, err := resolvers.NewContentFetcher(opts).Fetch(c.T.Context(), c.Peer.URL+"/content", newPopSigner(c.T))
			return err
		}},
		{Name: "NewGuardedClientWithRootCAs", Path: "/guarded", Drive: func(c call) error {
			return getGuarded(c, resolvers.NewGuardedClientWithRootCAs(c.Roots))
		}},
		{Name: "NewGuardedTransportWithRootCAs", Path: "/guarded", Drive: func(c call) error {
			return getGuarded(c, &http.Client{Transport: resolvers.NewGuardedTransportWithRootCAs(nil, c.Roots)})
		}},
		{Name: "NewGuardedTransportWithRootCAs over a base transport", Path: "/guarded", Drive: func(c call) error {
			transport := resolvers.NewGuardedTransportWithRootCAs(peernet.UntrustingBase(c), c.Roots)
			return getGuarded(c, &http.Client{Transport: transport})
		}},
		{Name: "SSRFGuard over a base carrying the roots", Path: "/guarded", RootsInOwnBase: true, Drive: func(c call) error {
			base := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: c.Roots, MinVersion: tls.VersionTLS12}}
			return getGuarded(c, &http.Client{Transport: resolvers.SSRFGuard(base)})
		}},
	}
}

// getGuarded sends a GET for the peer's /guarded with client.
func getGuarded(c call, client *http.Client) error {
	req, err := http.NewRequestWithContext(c.T.Context(), http.MethodGet, c.Peer.URL+"/guarded", nil)
	if err != nil {
		c.T.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}
