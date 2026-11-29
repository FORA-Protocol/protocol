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
//   - ContentFetchOptions: NewContentFetcher.
//
// Each leg is driven twice through its face. With no RootCAs it trusts the system
// pool, so the TLS handshake fails against the test CA and the peer receives no
// request. With RootCAs holding the test CA it reaches the peer. The peer answers
// 404, so a face that reached it may still return an error; what is asserted is
// whether the request arrived.

import (
	"context"
	"crypto/x509"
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

// trustLeg is one face that builds its own client.
type trustLeg struct {
	name string
	// path is the request the face sends to the peer.
	path string
	call func(c legCall) error
}

// legCall is one call of a leg: against peer, with pool as the face's RootCAs.
type legCall struct {
	ctx  context.Context
	t    *testing.T
	peer *peernet.Peer
	pool *x509.CertPool
}

func TestPeerEveryResolverLegTrustsOnlyItsRootCAs(t *testing.T) {
	for _, leg := range append(readerLegs(), resolverLegs()...) {
		t.Run(leg.name, func(t *testing.T) {
			peer := peernet.Serve(t, http.NotFoundHandler())
			peer.Refused(t, leg.call(legCall{t.Context(), t, peer, nil}))
			_ = leg.call(legCall{t.Context(), t, peer, peer.RootCAs})
			peer.Reached(t, leg.path)
		})
	}
}

// readerLegs are the document readers, which share ReadOptions.
func readerLegs() []trustLeg {
	return []trustLeg{
		{"ReadManifest", helpers.WellKnownPath, func(c legCall) error {
			_, err := resolvers.ReadManifest(c.ctx, c.peer.Host, resolvers.ReadOptions{RootCAs: c.pool})
			return err
		}},
		{"ReadWBADirectory", resolvers.WBADirectoryPath, func(c legCall) error {
			_, err := resolvers.ReadWBADirectory(c.ctx, c.peer.Host, resolvers.ReadOptions{RootCAs: c.pool})
			return err
		}},
		{"ReadRevocationList", "/revocations", func(c legCall) error {
			_, err := resolvers.ReadRevocationList(c.ctx, c.peer.URL+"/revocations", resolvers.ReadOptions{RootCAs: c.pool})
			return err
		}},
		{"ReadLicenseDocument", "/license", func(c legCall) error {
			license := &forav1.License{
				Uri:       proto.String(c.peer.URL + "/license"),
				UriDigest: proto.String("sha256:" + strings.Repeat("0", 64)),
			}
			_, err := resolvers.ReadLicenseDocument(c.ctx, license, resolvers.ReadOptions{RootCAs: c.pool})
			return err
		}},
	}
}

// resolverLegs are the resolvers, the directory fetcher and the content fetcher.
func resolverLegs() []trustLeg {
	return []trustLeg{
		{"WellKnownKeyResolver", "/jwks.json", func(c legCall) error {
			_, err := resolvers.NewWellKnownKeyResolver(c.peer.URL+"/jwks.json", resolvers.WellKnownOptions{RootCAs: c.pool}).
				Resolve(c.ctx, "kid")
			return err
		}},
		{"WellKnownEndpointResolver", helpers.WellKnownPath, func(c legCall) error {
			_, err := resolvers.NewWellKnownEndpointResolver(resolvers.WellKnownOptions{RootCAs: c.pool}).
				ResolveEndpoint(c.ctx, c.peer.Host)
			return err
		}},
		{"WellKnownRequirementsReader", helpers.WellKnownPath, func(c legCall) error {
			_, err := resolvers.NewWellKnownRequirementsReader(resolvers.WellKnownOptions{RootCAs: c.pool}).
				ResolveRegistrationRequirements(c.ctx, c.peer.Host)
			return err
		}},
		{"WBAKeyResolver", resolvers.WBADirectoryPath, func(c legCall) error {
			_, err := resolvers.NewWBAKeyResolver(resolvers.WBAKeyResolverOptions{RootCAs: c.pool}).
				Resolve(helpers.WithSignatureAgent(c.ctx, c.peer.URL), "kid")
			return err
		}},
		{"WBADirectoryFetcher", resolvers.WBADirectoryPath, func(c legCall) error {
			host, port, err := net.SplitHostPort(c.peer.Host)
			if err != nil {
				c.t.Fatal(err)
			}
			fetch := resolvers.NewWBADirectoryFetcher(nil, "https", port, resolvers.WBADirectoryFetcherOptions{RootCAs: c.pool})
			_, err = fetch(c.ctx, host)
			return err
		}},
		{"ContentFetcher", "/content", func(c legCall) error {
			_, err := resolvers.NewContentFetcher(resolvers.ContentFetchOptions{RootCAs: c.pool}).
				Fetch(c.ctx, c.peer.URL+"/content", newPopSigner(c.t))
			return err
		}},
	}
}
