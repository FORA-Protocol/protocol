package resolvers_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// ════════════════════════════════════════════════════════════════════════════

// ── wbaFixture ─────────────────────────────────────────────────────────────

// wbaFixture is the setup most WBA key-resolver tests share: one signing key
// ("k1") valid over a window, its thumbprint, and an origin serving a directory
// that lists it.
type wbaFixture struct {
	priv   ed25519.PrivateKey
	jwk    *forav1.JsonWebKey
	tp     string
	origin *stack.Origin
}

func newWBAFixture(t *testing.T, notBefore, notAfter time.Time, opts ...harness.Option) *wbaFixture {
	t.Helper()
	priv, jwk := newSigningKey("k1", notBefore, notAfter)
	origin := stack.NewOrigin(t, opts...)
	origin.Directory(marshalWBA(jwk))
	return &wbaFixture{
		priv:   priv,
		jwk:    jwk,
		tp:     mustThumbprint(t, priv.Public().(ed25519.PublicKey)),
		origin: origin,
	}
}

// revoke makes the directory declare its revocation_url and publishes a
// revocation snapshot of the given as_of naming revoked. The fixture's origin must
// serve on port 443 (harness.OnPort443), where profile 1.1 keeps the list.
func (f *wbaFixture) revoke(asOf time.Time, revoked ...string) {
	f.origin.Directory(marshalWBAWithRevocation(f.jwk, f.origin.RevocationURL()))
	f.origin.Revocations(marshalRevocation(asOf, revoked...))
}

// revokedResolver revokes the key at wbaAnchor, builds a resolver whose clock reads
// *now, and checks that it reports the key revoked.
func (f *wbaFixture) revokedResolver(t *testing.T, now *time.Time) *resolvers.WBAKeyResolver {
	t.Helper()
	f.revoke(wbaAnchor, f.tp)
	r := wbaResolverTTL(f.origin.Trust, time.Hour, func() time.Time { return *now })
	if _, err := r.Resolve(f.ctx(), f.tp); !errors.Is(err, helpers.ErrKeyRevoked) {
		t.Fatalf("precondition: want ErrKeyRevoked, got %v", err)
	}
	return r
}

// revokeFromOtherHost points the directory's revocation_url at another host on port
// 443, whose list revokes the key: a list the resolver must not read, and returns it.
func (f *wbaFixture) revokeFromOtherHost(t *testing.T) *stack.Origin {
	t.Helper()
	other := stack.NewOrigin(t, harness.Named("exchange"), harness.OnPort443())
	other.Revocations(marshalRevocation(wbaAnchor, f.tp))
	f.origin.Directory(marshalWBAWithRevocation(f.jwk, other.RevocationURL()))
	return other
}

// ctx carries the origin as the Signature-Agent.
func (f *wbaFixture) ctx() context.Context {
	return helpers.WithSignatureAgent(context.Background(), f.origin.URL)
}

// ── pollSignals ────────────────────────────────────────────────────────────

// pollSignals lets a deterministic-clock test cross exactly one revocation-poll boundary
// without sleeping, through the timer source the resolver already takes (After). Run
// arms its next tick by calling After, once at start and once more after each refresh
// completes, so the call is the signal that the poller is waiting, and the next call is
// the signal that the refresh it was woken for is done.
type pollSignals struct {
	armedCh chan struct{}
	clk     *harness.Clock
}

func newPollSignals(clk *harness.Clock) *pollSignals {
	return &pollSignals{armedCh: make(chan struct{}, 1), clk: clk}
}

// after is the timer source to give WBAKeyResolverOptions.After: the clock's, and a
// signal that the poller armed a tick.
func (p *pollSignals) after(d time.Duration) <-chan time.Time {
	tick := p.clk.After(d)
	select {
	case p.armedCh <- struct{}{}:
	default:
	}
	return tick
}

// crossOne waits for the poller to arm its tick timer, advances the clock by adv to
// fire it, then waits for the poller to arm the next one, which it does after the
// refresh completes. adv MUST exceed the jittered poll interval. No sleeps.
func (p *pollSignals) crossOne(adv time.Duration) {
	<-p.armedCh
	p.clk.Advance(adv)
	<-p.armedCh
}
