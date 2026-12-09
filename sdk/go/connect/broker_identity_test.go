package connect_test

import (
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
// client exists: a WBA directory that answers 200 with a well-formed body gives a
// client that reports the identity; no identity host, a directory that cannot be read,
// and one that answers 200 with a body that is not a directory each give no client.
func TestNewIdentifiedBrokerClient(t *testing.T) {
	t.Parallel()
	now := harness.Wall()
	k := harness.Key(t, "broker-identity")
	doc := &forav1.WBAFile{Keys: []*forav1.JsonWebKey{harness.JWK(k.Public, now.Add(-time.Hour), now.Add(time.Hour))}}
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
	if !errors.Is(err, resolvers.ErrDirectoryUnavailable) {
		t.Fatalf("an identity with no directory: %v, want ErrDirectoryUnavailable", err)
	}
	_, err = foraconnect.NewIdentifiedBrokerClient(t.Context(), helpers.Host{}, "https://broker.fora.test/",
		foraconnect.WithRootCAs(directory.Trust))
	if call := callErrorFrom(t, err); call.Kind != foraconnect.CallMalformed {
		t.Fatalf("no identity host: %v, want a malformed call", err)
	}
	garbled := harness.NewPeer(t, harness.Named("exchange-a"))
	garbled.Route(resolvers.WBADirectoryPath, harness.Bytes([]byte(`{"keys":"x"}`)).
		WithHeader("Content-Type", resolvers.WBADirectoryMediaType))
	_, err = foraconnect.NewIdentifiedBrokerClient(t.Context(), stack.Host(t, garbled.Host),
		"https://broker.fora.test/", foraconnect.WithRootCAs(garbled.Trust))
	if !errors.Is(err, helpers.ErrStrictViolation) || len(garbled.Paths()) != 1 {
		t.Fatalf("a directory that is not well-formed: %v after %d reads, want ErrStrictViolation after one",
			err, len(garbled.Paths()))
	}
	if foraconnect.NewBrokerClient("https://broker.fora.test/").Identity() != (helpers.Host{}) {
		t.Fatal("a client built without an identity reports one")
	}
}
