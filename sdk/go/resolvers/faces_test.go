package resolvers_test

// The resolver faces the corpus emitters drive, and the answer a recording transport
// gives them.

import (
	"context"
	"net/http"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/recorder"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// emptyDirectory answers every request with an empty directory.
var emptyDirectory = recorder.Reply(http.StatusOK,
	http.Header{"Content-Type": {resolvers.WBADirectoryMediaType}}, `{"keys":[]}`)

// The faces that read a host another party named, by the name every replay maps to its
// own public constructor or reader. The resolver-default and deprecated-option corpora
// both name them.
const (
	faceManifestReader   = "manifest_reader"
	faceDirectoryReader  = "wba_directory_reader"
	faceEndpointResolver = "wellknown_endpoint_resolver"
	faceRequirements     = "registration_requirements_reader"
	faceOfferDirectory   = "offer_directory_fetch"
)

// faceOptions are what a row sets on a host face: the client it injects (nil for the
// face's own default), the deprecated scheme and port, and an allow overlay.
type faceOptions struct {
	client       *http.Client
	scheme, port string
	allow        func(string) bool
}

// wellKnown is the well-known face options o sets.
func (o faceOptions) wellKnown() resolvers.WellKnownOptions {
	return resolvers.WellKnownOptions{HTTP: o.client, Scheme: o.scheme, Allow: o.allow}
}

// hostFaces calls each host face for host the way a caller would, with the options a
// row sets, and returns the face's error.
var hostFaces = map[string]func(ctx context.Context, host string, o faceOptions) error{
	faceManifestReader: func(ctx context.Context, host string, o faceOptions) error {
		_, err := resolvers.ReadManifest(ctx, host, resolvers.ReadOptions{Client: o.client, Scheme: o.scheme})
		return err
	},
	faceDirectoryReader: func(ctx context.Context, host string, o faceOptions) error {
		_, err := resolvers.ReadWBADirectory(ctx, host, resolvers.ReadOptions{Client: o.client, Scheme: o.scheme})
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
		_, err := resolvers.NewWBADirectoryFetcher(o.client, o.scheme, o.port)(ctx, host)
		return err
	},
}
