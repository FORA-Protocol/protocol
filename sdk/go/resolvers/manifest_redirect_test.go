package resolvers_test

import (
	"context"
	"errors"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// TestManifestReadsFollowNoRedirect: profile 1.1 reads no /.well-known/fora.json through
// a redirect, which replaces the five-redirect allowance. Each face that reads a manifest
// refuses a redirect as redirect_refused, even one to a manifest on the same origin, and
// never asks for what the redirect names; with the manifest served at its path, each
// face reads it.
func TestManifestReadsFollowNoRedirect(t *testing.T) {
	t.Parallel()
	for _, face := range []struct {
		name string
		read func(ctx context.Context, p *harness.Peer) error
	}{
		{"ReadManifest", func(ctx context.Context, p *harness.Peer) error {
			_, err := resolvers.ReadManifest(ctx, p.Host, reading(p))
			return err
		}},
		{"WellKnownEndpointResolver", func(ctx context.Context, p *harness.Peer) error {
			_, err := endpointResolver(p).ResolveEndpoint(ctx, p.Host)
			return err
		}},
		{"WellKnownRequirementsReader", func(ctx context.Context, p *harness.Peer) error {
			_, err := requirementsReader(p, nil).ResolveRegistrationRequirements(ctx, p.Host)
			return err
		}},
		{"DiscoverIssuer", func(ctx context.Context, p *harness.Peer) error {
			_, err := resolvers.DiscoverIssuer(ctx, p.URL+"/articles/1", reading(p))
			return err
		}},
	} {
		t.Run(face.name, func(t *testing.T) {
			t.Parallel()
			served := harness.NewPeer(t)
			served.Route(helpers.WellKnownPath, harness.JSON(stack.ManifestDoc(served.URL+"/fora.v1.ExchangeService",
				map[string]any{"entitlement_endpoint": served.URL + "/"})))
			if err := face.read(t.Context(), served); err != nil {
				t.Fatalf("the manifest at its path: %v", err)
			}
			moved := harness.NewPeer(t)
			moved.Route(helpers.WellKnownPath, harness.Redirect(moved.URL+"/elsewhere"))
			moved.Route("/elsewhere", harness.JSON(stack.ManifestDoc(moved.URL+"/fora.v1.ExchangeService", nil)))
			err := face.read(t.Context(), moved)
			_ = stack.Refused(t, err, "redirect_refused")
			if !errors.Is(err, resolvers.ErrDirectoryUnavailable) {
				t.Fatalf("err = %v, want it to wrap ErrDirectoryUnavailable", err)
			}
			for _, p := range moved.Paths() {
				if p == "/elsewhere" {
					t.Fatal("the read followed the redirect")
				}
			}
		})
	}
}
