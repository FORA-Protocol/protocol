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
//   - WBAKeyResolverOptions: NewWBAKeyResolver, and NewEntitlementKeyResolver, whose
//     options embed them (Key and Prefetch);
//   - ReadOptions for DiscoverIssuer, the agent's read of a site's fora.json;
//   - CachedOfferKeyResolverConfig: NewCachedOfferKeyResolver;
//   - ContentFetchOptions: NewContentFetcher, also over a BaseTransport whose own
//     root set trusts nothing, so RootCAs must replace that root set and keep the
//     base's other TLS settings (harness.UntrustingBase);
//   - NewGuardedClientWithRootCAs: the guarded client;
//   - NewGuardedTransportWithRootCAs: the guarded transport, also over a
//     BaseTransport whose own root set trusts nothing (harness.UntrustingBase);
//   - SSRFGuard, which takes no pool: a caller gives it roots in its base
//     transport's TLSClientConfig, which it keeps, so the leg's base carries them.
//
// Two tests drive this one table: TestEveryResolverLegKeepsTheGuardUnderRootCAs in
// process (stack.KeepGuard), and TestEveryResolverLegTrustsOnlyItsRootCAs in
// the peer suite (harness.TrustLegs).

import (
	"strings"

	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// leg is one face that builds its own client, and call one call of it.
type (
	leg  = harness.Leg
	call = harness.Call
)

// trustLegs is every leg of the package: the document readers, then the rest.
func trustLegs() []leg { return append(readerLegs(), resolverLegs()...) }

// readerLegs are the document readers, which share ReadOptions.
func readerLegs() []leg {
	return []leg{
		{Name: "ReadManifest", Path: helpers.WellKnownPath, Drive: func(c call) error {
			_, err := resolvers.ReadManifest(c.T.Context(), c.Target.Host, resolvers.ReadOptions{RootCAs: c.Roots})
			return err
		}},
		{Name: "ReadWBADirectory", Path: resolvers.WBADirectoryPath, Drive: func(c call) error {
			_, err := resolvers.ReadWBADirectory(c.T.Context(), c.Target.Host, resolvers.ReadOptions{RootCAs: c.Roots})
			return err
		}},
		{Name: "ReadRevocationList", Path: "/revocations", Drive: func(c call) error {
			opts := resolvers.ReadOptions{RootCAs: c.Roots}
			_, err := resolvers.ReadRevocationList(c.T.Context(), c.Target.URL+"/revocations", opts)
			return err
		}},
		{Name: "ReadLicenseDocument", Path: "/license", Drive: func(c call) error {
			license := &forav1.License{
				Uri:       proto.String(c.Target.URL + "/license"),
				UriDigest: proto.String("sha256:" + strings.Repeat("0", 64)),
			}
			_, err := resolvers.ReadLicenseDocument(c.T.Context(), license, resolvers.ReadOptions{RootCAs: c.Roots})
			return err
		}},
	}
}

// resolverLegs are the resolvers and the content fetcher.
func resolverLegs() []leg {
	return []leg{
		{
			Name:      "WellKnownKeyResolver",
			Path:      "/jwks.json",
			Unguarded: true,
			Drive: func(c call) error {
				opts := resolvers.WellKnownOptions{RootCAs: c.Roots}
				_, err := resolvers.NewWellKnownKeyResolver(c.Target.URL+"/jwks.json", opts).Resolve(c.T.Context(), "kid")
				return err
			},
		},
		{Name: "WellKnownEndpointResolver", Path: helpers.WellKnownPath, Drive: func(c call) error {
			_, err := resolvers.NewWellKnownEndpointResolver(resolvers.WellKnownOptions{RootCAs: c.Roots}).
				ResolveEndpoint(c.T.Context(), c.Target.Host)
			return err
		}},
		{Name: "WellKnownRequirementsReader", Path: helpers.WellKnownPath, Drive: func(c call) error {
			_, err := resolvers.NewWellKnownRequirementsReader(resolvers.WellKnownOptions{RootCAs: c.Roots}).
				ResolveRegistrationRequirements(c.T.Context(), c.Target.Host)
			return err
		}},
		{Name: "WBAKeyResolver", Path: resolvers.WBADirectoryPath, Drive: func(c call) error {
			_, err := resolvers.NewWBAKeyResolver(resolvers.WBAKeyResolverOptions{RootCAs: c.Roots}).
				Resolve(helpers.WithSignatureAgent(c.T.Context(), c.Target.URL), "kid")
			return err
		}},
		{Name: "CachedOfferKeyResolver", Path: resolvers.WBADirectoryPath, Drive: func(c call) error {
			// The domain carries the target's port, as an offer's domain does.
			_, err := resolvers.NewCachedOfferKeyResolver(resolvers.CachedOfferKeyResolverConfig{RootCAs: c.Roots}).
				Resolve(c.T.Context(), c.Target.Host)
			return err
		}},
		{Name: "DiscoverIssuer", Path: helpers.WellKnownPath, Drive: func(c call) error {
			opts := resolvers.ReadOptions{RootCAs: c.Roots}
			_, err := resolvers.DiscoverIssuer(c.T.Context(), c.Target.URL+"/articles/1", opts)
			return err
		}},
		{Name: "EntitlementKeyResolver.Key", Path: resolvers.EntitlementKeyDirectoryPath, Drive: func(c call) error {
			_, err := entitlementKeysOf(c).Key(c.T.Context(), stack.Host(c.T, c.Target.Host), "kid")
			return err
		}},
		{Name: "EntitlementKeyResolver.Prefetch", Path: resolvers.EntitlementKeyDirectoryPath, Drive: func(c call) error {
			return entitlementKeysOf(c).Prefetch(c.T.Context(), stack.Host(c.T, c.Target.Host))
		}},
		{Name: "ContentFetcher", Path: "/content", Drive: func(c call) error {
			_, err := resolvers.NewContentFetcher(resolvers.ContentFetchOptions{RootCAs: c.Roots}).
				Fetch(c.T.Context(), c.Target.URL+"/content", newPopSigner(c.T))
			return err
		}},
		{Name: "ContentFetcher over a base transport", Path: "/content", Drive: func(c call) error {
			opts := resolvers.ContentFetchOptions{BaseTransport: harness.UntrustingBase(c), RootCAs: c.Roots}
			_, err := resolvers.NewContentFetcher(opts).Fetch(c.T.Context(), c.Target.URL+"/content", newPopSigner(c.T))
			return err
		}},
		{Name: "NewGuardedClientWithRootCAs", Path: "/guarded", Drive: func(c call) error {
			return c.Get(resolvers.NewGuardedClientWithRootCAs(c.Roots), "/guarded")
		}},
		{Name: "NewGuardedTransportWithRootCAs", Path: "/guarded", Drive: func(c call) error {
			return c.GetOver(resolvers.NewGuardedTransportWithRootCAs(nil, c.Roots), "/guarded")
		}},
		{Name: "NewGuardedTransportWithRootCAs over a base transport", Path: "/guarded", Drive: func(c call) error {
			return c.GetOver(resolvers.NewGuardedTransportWithRootCAs(harness.UntrustingBase(c), c.Roots), "/guarded")
		}},
		{Name: "SSRFGuard over a base carrying the roots", Path: "/guarded", RootsInOwnBase: true, Drive: func(c call) error {
			return c.GetOver(resolvers.SSRFGuard(harness.GuardedBase(c.T, harness.BaseRoots(c.Roots))), "/guarded")
		}},
	}
}

// entitlementKeysOf is the entitlement key resolver the call drives, with the call's
// trust parameter. Its revocation-list reads go through the client its directory reads
// do, which the resolver builds once.
func entitlementKeysOf(c call) *resolvers.EntitlementKeyResolver {
	return resolvers.NewEntitlementKeyResolver(resolvers.EntitlementKeyResolverOptions{
		WBAKeyResolverOptions: resolvers.WBAKeyResolverOptions{RootCAs: c.Roots},
	})
}
