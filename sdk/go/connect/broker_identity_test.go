package connect_test

import (
	"context"
	"errors"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// TestNewIdentifiedBrokerClient: the Broker's identity host is checked before the
// client exists: a WBA directory that answers 200 with a key that verifies now gives a
// client that reports the identity; no identity host, a directory that cannot be read,
// and one that answers 200 with a body that is not a directory each give no client.
func TestNewIdentifiedBrokerClient(t *testing.T) {
	t.Parallel()
	now := harness.Wall()
	k, doc := identityDirectory(t, now)
	keyID, err := helpers.Thumbprint(k.Public)
	if err != nil {
		t.Fatal(err)
	}
	directory := directoryPeer(t, keyID, k.Private, doc, now)
	identity := stack.Host(t, directory.Host)
	b, err := foraconnect.NewIdentifiedBrokerClient(t.Context(), identity, "https://broker.fora.test/",
		foraconnect.WithRootCAs(directory.Trust))
	if err != nil || b.Identity() != identity {
		t.Fatalf("NewIdentifiedBrokerClient = %v, %v; want a client for %s", b, err, identity)
	}
	missing := harness.NewPeer(t, harness.Named("broker"))
	_, err = foraconnect.NewIdentifiedBrokerClient(t.Context(), stack.Host(t, missing.Host), "https://broker.fora.test/",
		foraconnect.WithRootCAs(missing.Trust))
	wantCallError(t, err, foraconnect.CallUnreachable)
	if !errors.Is(err, resolvers.ErrDirectoryUnavailable) {
		t.Fatalf("an identity with no directory: %v, want ErrDirectoryUnavailable", err)
	}
	_, err = foraconnect.NewIdentifiedBrokerClient(t.Context(), helpers.Host{}, "https://broker.fora.test/",
		foraconnect.WithRootCAs(directory.Trust))
	wantCallError(t, err, foraconnect.CallMalformed)
	garbled := stack.NewOrigin(t, harness.Named("exchange-a"))
	garbled.Directory([]byte(`{"keys":"x"}`))
	_, err = foraconnect.NewIdentifiedBrokerClient(t.Context(), stack.Host(t, garbled.Host),
		"https://broker.fora.test/", foraconnect.WithRootCAs(garbled.Trust))
	wantCallError(t, err, foraconnect.CallUnreachable)
	if !errors.Is(err, resolvers.ErrDirectoryUnavailable) || garbled.DirectoryHits() != 1 {
		t.Fatalf("a directory that is not well-formed: %v after %d reads, want ErrDirectoryUnavailable after one",
			err, garbled.DirectoryHits())
	}
	if foraconnect.NewBrokerClient("https://broker.fora.test/").Identity() != (helpers.Host{}) {
		t.Fatal("a client built without an identity reports one")
	}
}

// TestNewIdentifiedBrokerClientNeedsAKeyThatVerifiesNow: a directory that answers 200
// but lists no key that verifies now gives no client: no key at all, only a key past
// its not_after, and a key whose directory's revocation list cannot be read.
func TestNewIdentifiedBrokerClientNeedsAKeyThatVerifiesNow(t *testing.T) {
	t.Parallel()
	now := harness.Wall()
	k := harness.Key(t, "broker-identity")
	for _, c := range []struct {
		name string
		doc  func(p *stack.Origin) *forav1.WBAFile
		kind foraconnect.CallErrorKind
		want error
	}{
		{
			"no key", func(*stack.Origin) *forav1.WBAFile { return &forav1.WBAFile{} },
			foraconnect.CallNotSent, helpers.ErrUnknownKey,
		},
		{"a key past its not_after", func(*stack.Origin) *forav1.WBAFile {
			return &forav1.WBAFile{Keys: []*forav1.JsonWebKey{harness.JWK(k.Public, now.Add(-2*time.Hour), now.Add(-time.Hour))}}
		}, foraconnect.CallNotSent, helpers.ErrKeyOutsideWindow},
		{"a revocation list that cannot be read", func(p *stack.Origin) *forav1.WBAFile {
			revocations := p.RevocationURL()
			return &forav1.WBAFile{
				Keys:          []*forav1.JsonWebKey{harness.JWK(k.Public, now.Add(-time.Hour), now.Add(time.Hour))},
				RevocationUrl: &revocations,
			}
		}, foraconnect.CallUnreachable, resolvers.ErrRevocationUnevaluated},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			p := stack.NewOrigin(t, harness.Named("broker"))
			p.Directory(c.doc(p))
			b, err := foraconnect.NewIdentifiedBrokerClient(t.Context(), stack.Host(t, p.Host), "https://broker.fora.test/",
				foraconnect.WithRootCAs(p.Trust))
			wantCallError(t, err, c.kind)
			if b != nil || !errors.Is(err, c.want) {
				t.Fatalf("NewIdentifiedBrokerClient = %v, %v; want no client and %v", b, err, c.want)
			}
		})
	}
}

// TestNewIdentifiedBrokerClientReadsThroughTheCallersClient: the identity read takes
// the Broker calls' leg, so a client the caller supplies with WithHTTPClient makes it.
// With no WithRootCAs, only that client trusts the run's test CA, so the read reaches
// the directory through it or not at all.
func TestNewIdentifiedBrokerClientReadsThroughTheCallersClient(t *testing.T) {
	t.Parallel()
	_, doc := identityDirectory(t, harness.Wall())
	p := stack.NewOrigin(t, harness.Named("broker"))
	p.Directory(doc)
	identity := stack.Host(t, p.Host)
	b, err := foraconnect.NewIdentifiedBrokerClient(t.Context(), identity, "https://broker.fora.test/",
		foraconnect.WithHTTPClient(harness.OwnClient(t, p.Target)))
	if err != nil || b.Identity() != identity {
		t.Fatalf("NewIdentifiedBrokerClient = %v, %v; want a client for %s", b, err, identity)
	}
	p.Reached(t, resolvers.WBADirectoryPath, err)
}

// TestNewIdentifiedBrokerClientKeepsTheCallersTimeout: the identity read takes the
// Timeout of the client the caller supplies with WithHTTPClient, so a directory that
// answers and then stalls fails at that bound.
func TestNewIdentifiedBrokerClientKeepsTheCallersTimeout(t *testing.T) {
	t.Parallel()
	p := stack.NewOrigin(t, harness.Named("broker"))
	p.Directory(harness.Stall(nil))
	own := harness.OwnClient(t, p.Target)
	own.Timeout = 500 * time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	start := harness.Wall()
	_, err := foraconnect.NewIdentifiedBrokerClient(ctx, stack.Host(t, p.Host), "https://broker.fora.test/",
		foraconnect.WithHTTPClient(own))
	if elapsed := time.Since(start); err == nil || elapsed > 5*time.Second {
		t.Fatalf("NewIdentifiedBrokerClient against a stalled directory: %v after %v, want a failure at the "+
			"client's Timeout", err, elapsed)
	}
	wantCallError(t, err, foraconnect.CallUnreachable)
}

// identityDirectory is the Broker's identity key and a WBA directory that lists it,
// valid from an hour before now to an hour after.
func identityDirectory(t *testing.T, now time.Time) (harness.KeyPair, *forav1.WBAFile) {
	t.Helper()
	k := harness.Key(t, "broker-identity")
	return k, &forav1.WBAFile{Keys: []*forav1.JsonWebKey{harness.JWK(k.Public, now.Add(-time.Hour), now.Add(time.Hour))}}
}
