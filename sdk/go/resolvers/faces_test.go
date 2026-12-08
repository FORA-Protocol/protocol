package resolvers_test

// The resolver faces the corpus emitters drive, and the answer a recording client
// gives them (harness.Recording).

import (
	"context"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// emptyDirectory answers every request with an empty directory.
var emptyDirectory = harness.Bytes([]byte(`{"keys":[]}`)).
	WithHeader("Content-Type", resolvers.WBADirectoryMediaType)

// The faces that read a host another party named, by the name every replay maps to its
// own public constructor or reader. The resolver-default and wba-join corpora both name
// them.
const (
	faceManifestReader   = "manifest_reader"
	faceDirectoryReader  = "wba_directory_reader"
	faceEndpointResolver = "wellknown_endpoint_resolver"
	faceRequirements     = "registration_requirements_reader"
	faceOfferDirectory   = "offer_directory_fetch"
)

// faceOptions are what a row sets on a host face: the client it supplies (none for the
// face's own default).
type faceOptions struct {
	own harness.Supplied
}

// wellKnown is the well-known face options o sets.
func (o faceOptions) wellKnown() resolvers.WellKnownOptions {
	return resolvers.WellKnownOptions{HTTP: o.own.Client()}
}

// hostFaces calls each host face for host the way a caller would, with the options a
// row sets, and returns the face's error.
var hostFaces = map[string]func(ctx context.Context, host string, o faceOptions) error{
	faceManifestReader: func(ctx context.Context, host string, o faceOptions) error {
		_, err := resolvers.ReadManifest(ctx, host, resolvers.ReadOptions{Client: o.own.Client()})
		return err
	},
	faceDirectoryReader: func(ctx context.Context, host string, o faceOptions) error {
		_, err := resolvers.ReadWBADirectory(ctx, host, resolvers.ReadOptions{Client: o.own.Client()})
		return err
	},
	faceEndpointResolver: func(ctx context.Context, host string, o faceOptions) error {
		_, err := resolvers.NewWellKnownEndpointResolver(o.wellKnown()).ResolveEndpoint(ctx, host)
		return err
	},
	faceRequirements: func(ctx context.Context, host string, o faceOptions) error {
		_, err := resolvers.NewWellKnownRequirementsReader(o.wellKnown()).ResolveRegistrationRequirements(ctx, host)
		return err
	},
	faceOfferDirectory: func(ctx context.Context, host string, o faceOptions) error {
		cfg := resolvers.CachedOfferKeyResolverConfig{HTTP: o.own.Client()}
		_, err := resolvers.NewCachedOfferKeyResolver(cfg).Resolve(ctx, host)
		return err
	},
}
