package resolvers_test

// The trust parameter, RootCAs, on every leg this package builds a client for. These
// are the faces that build their own client or transport when the caller injects none,
// each given its RootCAs through its own options value:
//
//   - ReadOptions: ReadManifest, ReadWBADirectory, ReadRevocationList and
//     ReadLicenseDocument;
//   - WellKnownOptions: NewWellKnownKeyResolver, NewWellKnownEndpointResolver and
//     NewWellKnownRequirementsReader. The key resolver fetches one URL its operator
//     chose, so it is built without the SSRF guard (Unguarded);
//   - WBAKeyResolverOptions: NewWBAKeyResolver;
//   - WBADirectoryFetcherOptions: NewWBADirectoryFetcher;
//   - ContentFetchOptions: NewContentFetcher, also over a BaseTransport whose own
//     root set trusts nothing, so RootCAs must replace that root set and keep the
//     base's other TLS settings (trustlegs.UntrustingBase);
//   - NewGuardedClientWithRootCAs: the guarded client;
//   - NewGuardedTransportWithRootCAs: the guarded transport, also over a
//     BaseTransport whose own root set trusts nothing (trustlegs.UntrustingBase);
//   - SSRFGuard, which takes no pool: a caller gives it roots in its base
//     transport's TLSClientConfig, which it keeps, so the leg's base carries them.
//
// Two tests drive this one table: TestEveryResolverLegKeepsTheGuardUnderRootCAs in
// process (trustlegs.KeepGuard), and TestPeerEveryResolverLegTrustsOnlyItsRootCAs in
// the peer suite (peernet.TrustLegs).

import (
	"crypto/tls"
	"net"
	"net/http"
	"strings"

	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/trustlegs"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// trustLegs is every leg of the package: the document readers, then the rest.
func trustLegs() []trustlegs.Leg { return append(readerLegs(), resolverLegs()...) }

// readerLegs are the document readers, which share ReadOptions.
func readerLegs() []trustlegs.Leg {
	return []trustlegs.Leg{
		{Name: "ReadManifest", Path: helpers.WellKnownPath, Drive: func(c trustlegs.Call) error {
			_, err := resolvers.ReadManifest(c.T.Context(), c.Target.Host, resolvers.ReadOptions{RootCAs: c.Roots})
			return err
		}},
		{Name: "ReadWBADirectory", Path: resolvers.WBADirectoryPath, Drive: func(c trustlegs.Call) error {
			_, err := resolvers.ReadWBADirectory(c.T.Context(), c.Target.Host, resolvers.ReadOptions{RootCAs: c.Roots})
			return err
		}},
		{Name: "ReadRevocationList", Path: "/revocations", Drive: func(c trustlegs.Call) error {
			opts := resolvers.ReadOptions{RootCAs: c.Roots}
			_, err := resolvers.ReadRevocationList(c.T.Context(), c.Target.URL+"/revocations", opts)
			return err
		}},
		{Name: "ReadLicenseDocument", Path: "/license", Drive: func(c trustlegs.Call) error {
			license := &forav1.License{
				Uri:       proto.String(c.Target.URL + "/license"),
				UriDigest: proto.String("sha256:" + strings.Repeat("0", 64)),
			}
			_, err := resolvers.ReadLicenseDocument(c.T.Context(), license, resolvers.ReadOptions{RootCAs: c.Roots})
			return err
		}},
	}
}

// resolverLegs are the resolvers, the directory fetcher and the content fetcher.
func resolverLegs() []trustlegs.Leg {
	return []trustlegs.Leg{
		{
			Name:      "WellKnownKeyResolver",
			Path:      "/jwks.json",
			Unguarded: true,
			Drive: func(c trustlegs.Call) error {
				opts := resolvers.WellKnownOptions{RootCAs: c.Roots}
				_, err := resolvers.NewWellKnownKeyResolver(c.Target.URL+"/jwks.json", opts).Resolve(c.T.Context(), "kid")
				return err
			},
		},
		{Name: "WellKnownEndpointResolver", Path: helpers.WellKnownPath, Drive: func(c trustlegs.Call) error {
			_, err := resolvers.NewWellKnownEndpointResolver(resolvers.WellKnownOptions{RootCAs: c.Roots}).
				ResolveEndpoint(c.T.Context(), c.Target.Host)
			return err
		}},
		{Name: "WellKnownRequirementsReader", Path: helpers.WellKnownPath, Drive: func(c trustlegs.Call) error {
			_, err := resolvers.NewWellKnownRequirementsReader(resolvers.WellKnownOptions{RootCAs: c.Roots}).
				ResolveRegistrationRequirements(c.T.Context(), c.Target.Host)
			return err
		}},
		{Name: "WBAKeyResolver", Path: resolvers.WBADirectoryPath, Drive: func(c trustlegs.Call) error {
			_, err := resolvers.NewWBAKeyResolver(resolvers.WBAKeyResolverOptions{RootCAs: c.Roots}).
				Resolve(helpers.WithSignatureAgent(c.T.Context(), c.Target.URL), "kid")
			return err
		}},
		{Name: "WBADirectoryFetcher", Path: resolvers.WBADirectoryPath, Drive: func(c trustlegs.Call) error {
			host, port, err := net.SplitHostPort(c.Target.Host)
			if err != nil {
				c.T.Fatal(err)
			}
			fetch := resolvers.NewWBADirectoryFetcher(nil, "https", port, resolvers.WBADirectoryFetcherOptions{RootCAs: c.Roots})
			_, err = fetch(c.T.Context(), host)
			return err
		}},
		{Name: "ContentFetcher", Path: "/content", Drive: func(c trustlegs.Call) error {
			_, err := resolvers.NewContentFetcher(resolvers.ContentFetchOptions{RootCAs: c.Roots}).
				Fetch(c.T.Context(), c.Target.URL+"/content", newPopSigner(c.T))
			return err
		}},
		{Name: "ContentFetcher over a base transport", Path: "/content", Drive: func(c trustlegs.Call) error {
			opts := resolvers.ContentFetchOptions{BaseTransport: trustlegs.UntrustingBase(c), RootCAs: c.Roots}
			_, err := resolvers.NewContentFetcher(opts).Fetch(c.T.Context(), c.Target.URL+"/content", newPopSigner(c.T))
			return err
		}},
		{Name: "NewGuardedClientWithRootCAs", Path: "/guarded", Drive: func(c trustlegs.Call) error {
			return getGuarded(c, resolvers.NewGuardedClientWithRootCAs(c.Roots))
		}},
		{Name: "NewGuardedTransportWithRootCAs", Path: "/guarded", Drive: func(c trustlegs.Call) error {
			return getGuarded(c, &http.Client{Transport: resolvers.NewGuardedTransportWithRootCAs(nil, c.Roots)})
		}},
		{Name: "NewGuardedTransportWithRootCAs over a base transport", Path: "/guarded", Drive: func(c trustlegs.Call) error {
			transport := resolvers.NewGuardedTransportWithRootCAs(trustlegs.UntrustingBase(c), c.Roots)
			return getGuarded(c, &http.Client{Transport: transport})
		}},
		{
			Name:           "SSRFGuard over a base carrying the roots",
			Path:           "/guarded",
			RootsInOwnBase: true,
			Drive: func(c trustlegs.Call) error {
				base := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: c.Roots, MinVersion: tls.VersionTLS12}}
				return getGuarded(c, &http.Client{Transport: resolvers.SSRFGuard(base)})
			},
		},
	}
}

// getGuarded sends a GET for the peer's /guarded with client.
func getGuarded(c trustlegs.Call, client *http.Client) error {
	req, err := http.NewRequestWithContext(c.T.Context(), http.MethodGet, c.Target.URL+"/guarded", nil)
	if err != nil {
		c.T.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}
