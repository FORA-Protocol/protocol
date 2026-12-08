package resolvers_test

// What a document read, a directory resolver and a guarded transport hold whatever client
// or settings the caller supplies: TLS verification stays on, a read is https from its
// first URL through every hop and follows at most five of them, and the key resolver's
// default client dials the origin its operator chose and nothing else without the guard.

import (
	"context"
	"crypto/tls"
	"strings"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// A transport built over a base that turns verification off still verifies: the peer's
// certificate chains to the run's test CA, which the system pool does not hold, so the
// handshake is refused, and the guard's own settings (the address pin, https only) stay.
func TestPeerGuardedTransportKeepsTLSVerificationOn(t *testing.T) {
	for _, name := range []string{"NewGuardedTransport", "SSRFGuard"} {
		t.Run(name, func(t *testing.T) {
			peer := harness.NewPeer(t)
			base := harness.GuardedBase(t)
			base.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
			var err error
			if name == "SSRFGuard" {
				_, err = harness.StatusOver(t, resolvers.SSRFGuard(base), peer.URL)
			} else {
				_, err = harness.StatusOver(t, resolvers.NewGuardedTransport(base), peer.URL)
			}
			peer.Untrusted(t, err)
		})
	}
}

// A read through a client the caller supplies is https from the first URL: a plaintext
// URL is refused with scheme_refused before the client dials anything, whichever reader
// takes it.
func TestPeerAReadThroughASuppliedClientRefusesAPlaintextURL(t *testing.T) {
	peer := harness.NewPeer(t)
	opts := resolvers.ReadOptions{Client: harness.OwnClient(t, peer.Target)}
	ctx := context.Background()
	plain := "http://" + peer.Host
	for name, read := range map[string]func() error{
		"ReadRevocationList": func() error {
			_, err := resolvers.ReadRevocationList(ctx, plain+"/revocations", opts)
			return err
		},
		"ReadWBADirectory": func() error {
			_, err := resolvers.ReadWBADirectory(ctx, plain+resolvers.WBADirectoryPath, opts)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := read()
			if got := helpers.RefusalReason(err); got != "scheme_refused" {
				t.Fatalf("err = %v (reason %q), want scheme_refused", err, got)
			}
			if n := peer.Connections(); n != 0 {
				t.Fatalf("the plaintext read opened %d connections", n)
			}
		})
	}
}

// A redirect on a supplied client meets the license document read's own rules, the one
// read that follows redirects: a hop to plaintext http is refused, and a chain of more
// than five is cut, though the client's own policy follows ten.
func TestPeerAReadThroughASuppliedClientVetsEveryHop(t *testing.T) {
	t.Run("a hop to plaintext", func(t *testing.T) {
		peer := harness.AnsweringPeer(t, harness.Redirect("http://plain.example/license"))
		_, err := resolvers.ReadLicenseDocument(context.Background(), licenseAt(peer.URL+"/license"),
			resolvers.ReadOptions{Client: harness.OwnClient(t, peer.Target)})
		if got := helpers.RefusalReason(err); got != "scheme_refused" {
			t.Fatalf("err = %v (reason %q), want scheme_refused", err, got)
		}
	})
	t.Run("a chain longer than five", func(t *testing.T) {
		peer := harness.NewPeer(t)
		peer.AnswerFunc(func(harness.Request) harness.Answer { return harness.Redirect(peer.URL + "/again") })
		client := harness.OwnClient(t, peer.Target)
		client.CheckRedirect = nil // net/http's own policy, ten hops
		_, err := resolvers.ReadLicenseDocument(context.Background(), licenseAt(peer.URL+"/license"),
			resolvers.ReadOptions{Client: client})
		if got := helpers.RefusalReason(err); got != "redirect_refused" {
			t.Fatalf("err = %v (reason %q), want redirect_refused", err, got)
		}
		if n := len(peer.Requests()); n != 6 {
			t.Fatalf("the read made %d requests, want the first and five hops", n)
		}
	})
}

// The key resolver dials the origin its operator configured with no address guard, and a
// redirect the server chose to another host is dialled through the guard: a redirect into
// a reserved address is refused at the dial, and one back to the configured origin is
// followed.
func TestPeerTheKeyResolverGuardsARedirectOffItsOrigin(t *testing.T) {
	t.Run("to a reserved address", func(t *testing.T) {
		blocked := harness.NewBlocked(t)
		origin := harness.AnsweringPeer(t, harness.Redirect(blocked.URL+"/jwks.json"))
		r := resolvers.NewWellKnownKeyResolver(origin.URL+"/jwks.json", resolvers.WellKnownOptions{RootCAs: origin.Trust})
		_, err := r.Resolve(context.Background(), "kid")
		if got := helpers.RefusalReason(err); got != "address_refused" {
			t.Fatalf("err = %v (reason %q), want address_refused", err, got)
		}
		if blocked.Connections() != 0 {
			t.Fatal("the reserved address was dialled")
		}
	})
	t.Run("to the configured origin", func(t *testing.T) {
		origin := harness.NewPeer(t)
		origin.Route("/start", harness.Redirect(origin.URL+"/jwks.json"))
		origin.Route("/jwks.json", jwksAnswer(nil))
		r := resolvers.NewWellKnownKeyResolver(origin.URL+"/start", resolvers.WellKnownOptions{RootCAs: origin.Trust})
		if _, err := r.Resolve(context.Background(), "kid"); err == nil || helpers.RefusalReason(err) != "" {
			t.Fatalf("err = %v: a redirect within the origin must be followed, ending in an unknown key", err)
		}
		if n := len(origin.Requests()); n != 2 {
			t.Fatalf("the origin saw %d requests, want the start and the redirect's target", n)
		}
	})
}

// licenseAt is a license whose document is at uri, with a well-formed digest.
func licenseAt(uri string) *forav1.License {
	digest := "sha256:" + strings.Repeat("0", 64)
	return &forav1.License{Uri: &uri, UriDigest: &digest}
}
