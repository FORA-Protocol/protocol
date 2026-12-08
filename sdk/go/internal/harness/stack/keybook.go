package stack

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

// KeyBook is a helpers.KeySource over keys a test lists, for the L1 entitlement
// checks, which never dial: the resolvers' own KeySource is tested on the peer
// network. It counts every lookup per host, answers a host a test marks Down as
// an unreadable directory, and a key a test Revokes as revoked.
type KeyBook struct {
	mu      sync.Mutex
	keys    map[string]helpers.VerificationKey // host + " " + kid
	down    map[string]bool
	revoked map[string]bool
	lookups map[string]int
}

// NewKeyBook returns an empty KeyBook.
func NewKeyBook(tb testing.TB) *KeyBook {
	tb.Helper()
	return &KeyBook{
		keys: map[string]helpers.VerificationKey{}, down: map[string]bool{},
		revoked: map[string]bool{}, lookups: map[string]int{},
	}
}

// List lists k in host's directory, valid from notBefore to notAfter, under its
// RFC 7638 thumbprint, and returns that thumbprint.
func (b *KeyBook) List(tb testing.TB, host helpers.Host, k harness.KeyPair, notBefore, notAfter time.Time) string {
	tb.Helper()
	kid := Thumbprint(tb, k)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.keys[host.String()+" "+kid] = helpers.VerificationKey{Public: k.Public, NotBefore: notBefore, NotAfter: notAfter}
	return kid
}

// Down makes host's directory unreadable.
func (b *KeyBook) Down(host helpers.Host) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.down[host.String()] = true
}

// Revoke lists the key kid in its directory's revocation list.
func (b *KeyBook) Revoke(kid string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.revoked[kid] = true
}

// Lookups returns how many keys were asked for in host's directory.
func (b *KeyBook) Lookups(host helpers.Host) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.lookups[host.String()]
}

// Key is the KeySource lookup.
func (b *KeyBook) Key(_ context.Context, host helpers.Host, kid string) (helpers.VerificationKey, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	name := host.String()
	b.lookups[name]++
	k, ok := b.keys[name+" "+kid]
	switch {
	case b.down[name]:
		return helpers.VerificationKey{}, fmt.Errorf("stack: the directory of %s cannot be read", name)
	case b.revoked[kid]:
		return helpers.VerificationKey{}, fmt.Errorf("%w: %s", helpers.ErrKeyRevoked, kid)
	case !ok:
		return helpers.VerificationKey{}, fmt.Errorf("%w: %s %s", helpers.ErrUnknownKey, name, kid)
	default:
		return k, nil
	}
}
